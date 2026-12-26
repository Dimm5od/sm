// noinspection JSDeprecatedSymbols

/**
 * @file main.js — вся клиентская логика SMemo (Secure Memo).
 *
 * Приложение — одностраничное, без сборки, модулей и внешних зависимостей: весь код
 * выполняется в глобальной области видимости, UI представляет собой набор скрытых
 * <div>-«областей» в index.html, между которыми переключает {@link switchTo}.
 *
 * Модель безопасности (важно понимать перед любыми правками):
 *  1. Пользователь вводит только парольную фразу. Из неё {@link genKeys} детерминированно
 *     выводит ЧЕТЫРЕ независимые сущности: login (идентификатор на сервере), secretKey
 *     (ключ для подписи API-запросов), aesKey (ключ шифрования содержимого) и ENC
 *     (состояние детерминированного кодировщика для серверного поиска).
 *  2. Сервер никогда не получает ни фразу, ни производные от неё ключи шифрования —
 *     только login, secretKey и уже зашифрованные данные.
 *  3. Содержимое заметок шифруется AES-256-GCM ({@link encryptText}), а заголовок и теги
 *     ДОПОЛНИТЕЛЬНО кодируются односторонним детерминированным кодом
 *     ({@link makeEncState}) — только он позволяет серверу выполнять FULLTEXT-поиск,
 *     не зная открытого текста.
 *
 * Соглашение об именах полей заметки, одинаковое на клиенте, в API и в БД:
 *   title / tags  — детерминированно кодированные значения (поисковый индекс);
 *   rtitle/ rtags — те же значения, но зашифрованные AES ("r" = real);
 *   text / content — зашифрованное AES тело заметки.
 */

// ============================================================================================================
// ===================== Глобальные переменные ================================================================
// ============================================================================================================

/**
 * Версия API, с которой этот клиент гарантированно совместим.
 * Сервер возвращает свою версию в поле `v` каждого ответа; при расхождении
 * пользователю показывается предупреждение (см. {@link doLogin}).
 * ВАЖНО: должна совпадать с константой API_VERSION в api.php.
 * @type {string}
 */
const required_api_version = '1.2';

/** Версия клиента, показывается в разделе «Справка». @type {string} */
const client_version = '1.2';

/**
 * Сборка main.js, показывается внизу страницы рядом со сборкой index.html. Меняется при
 * каждой выгрузке вместе с тремя местами в index.html: `main.css?v`, `main.js?v` и `buildHtml`.
 * @type {string}
 */
const client_build = '261226.3';

/**
 * Ключ AES-GCM текущего пользователя. Выводится из парольной фразы в {@link genKeys}
 * и живёт только в памяти вкладки — ни в одно хранилище не пишется.
 * @type {CryptoKey|false|undefined}
 */
let aesKey;

/**
 * Отдельный ключ AES-GCM для инструмента «Text Tools» (шифрование произвольного
 * текста с произвольной фразой, никак не связанного с заметками пользователя).
 * @type {CryptoKey|undefined}
 */
let textAesKey;

/**
 * Ключ подписи API-запросов (15 hex-символов). В отличие от aesKey он ИЗВЕСТЕН серверу:
 * хранится в users.secret_key и используется обеими сторонами для расчёта sha256-подписи.
 * Доступа к содержимому заметок не даёт.
 * @type {string|false|undefined}
 */
let secretKey;

/** Идентификатор пользователя на сервере (15 hex-символов), выводится из фразы. @type {string|false|undefined} */
let login;

/**
 * Состояние детерминированного кодировщика, результат {@link makeEncState}.
 * Единственный метод, который используется снаружи, — `ENC.encodeForIndex(text)`.
 * @type {{encodeForIndex: function(string): Promise<string>, codesLen: number}|false|undefined}
 */
let ENC;

/** URL выбранного пользователем сервера API (значение <select id="apiServer">). @type {string|undefined} */
let apiUrl;

/**
 * Идентификатор области UI, показанной последней (первый элемент списка в {@link switchTo}).
 * Используется обработчиком клавиш {@link escHandler}, чтобы понимать контекст нажатия.
 * @type {string|undefined}
 */
let activeArea;

/** Признак успешно выполненного входа. Проверяется перед любой операцией с данными. @type {boolean} */
let isLoggedIn = false;

/**
 * Текущая позиция в истории браузера с точки зрения обработки кнопки «Назад»
 * (см. {@link historyPushUp}): 0 — исходная запись страницы, 1–2 — служебные записи-заглушки.
 * В сами записи кладётся только этот номер (`{smemo: n}`): ни id, ни заголовков заметок,
 * URL не меняется. Значение переживает перезагрузку страницы вместе с history.state.
 * @type {number}
 */
let histPos = Math.min(2, Number(history.state && history.state.smemo) || 0);

/** Идёт обработка popstate — добавлять записи в историю в это время нельзя. @type {boolean} */
let histBusy = false;

/**
 * Вкладки, открытые отсюда через {@link openNoteInNewTab} и ещё не получившие фразу:
 * окно -> id заметки, которую в нём надо показать.
 * @type {Map<Window, number>}
 */
const pendingTabs = new Map();

/** Оценка сложности введённой фразы в процентах, обновляется {@link evaluatePassphrase}. @type {number} */
let scorePassphrase = 0;

/**
 * Максимальный размер запроса к серверу в байтах. Значение по умолчанию используется
 * до входа; после логина сервер присылает своё в поле `max_input` (API >= 1.1).
 * @type {number}
 */
let serverMaxInput = 5 * 1024 * 1024;

/**
 * Таймаут одного запроса к серверу, мс. Без него запрос к «зависшему» серверу ждал бы ответа
 * бесконечно. Значение большое намеренно: backup/restore гонят мегабайты по медленному каналу.
 * @type {number}
 */
const REQUEST_TIMEOUT_MS = 120000;

// Настройки по умолчанию
let debugIsOn = false;  // по умолчанию отладка выключена
let enableTools = false; // По умолчанию Text Tools отключены
let unsafePassphrase = false; // По умолчанию включена проверка комплексности паролей
let settingSavePassphrase = '0'; // По умолчанию сохранение секрета отключено


// Текстовые ресурсы
const messageStorageUnavailable = 'Похоже локальное хранилище не доступно. Настройка будет работать только до перезагрузки страницы!';
const messagePleaseLoginFirst = 'Ошибка: вход не выполнен!\n\nПеред выполнением этого действия нужно войти на сервер!';

// ============================================================================================================
// ===================== Назначение обработчиков событий ======================================================
// ============================================================================================================
// Обработчики навешиваются сразу при разборе скрипта, а не по DOMContentLoaded: тег <script>
// подключён в конце <body>, поэтому все элементы к этому моменту уже существуют.
// Исключение — блок в DOMContentLoaded ниже: там инициализация, которой нужны размеры элементов.

// Показываем иконки при вводе passphrase и обновляем индикатор "надежности" по мере набора секрета
document.getElementById('passphrase').addEventListener('input', async (e) => {
    await updateSecretIcons(['secretIcons', 'secretIcons2'], e.currentTarget.value);
    evaluatePassphrase('passphrase', 'progress');
});

document.getElementById('passphrase2').addEventListener('input', async (e) => {
    await updateSecretIcons('secretIcons4', e.currentTarget.value);
    evaluatePassphrase('passphrase2', 'progress2');

});
document.getElementById('passphrase1').addEventListener('input', async (e) => {
    await updateSecretIcons('secretIcons3', e.currentTarget.value);
});
// Enter в поле новой фразы не должен отправлять форму и перезагружать страницу
document.getElementById('passwdForm').addEventListener('submit', e => e.preventDefault());
document.getElementById('enableDebug').addEventListener('change', updateSettingDebug); // Изменение настройки "Включить отладку"
document.getElementById('debugToggle').addEventListener('click', debugToggle); // Сворачивает / разворачивает панель отладки
document.getElementById('unsafePassphrase').addEventListener('change', updateSettingUnsafePassphrase); // Изменение настройки "Разрешить простые фразы"
document.getElementById('enableTools').addEventListener('change', updateSettingTools);
document.getElementById('savePassphrase').addEventListener('change', updateSettingSavePassphrase); // Изменение настройки "Сохранить секретную фразу"
document.getElementById('terminateAccountBtn').addEventListener('click', handlerTerminateAccount); // Account termination
document.getElementById('doDecodeTextBtn').addEventListener('click', handlerDecryptText);  // Decrypt text button
document.getElementById('apiServer').addEventListener('change', updateApiServer); // Сохранение выбранного сервера при изменении
document.getElementById('btnTextArea').addEventListener('click', onBtnTextAreaClick); // Show crypt / decrypt text form
document.getElementById('btnLogout').addEventListener('click', onBtnLogoutClick); // Logout button
document.getElementById('btnFidoLogin').addEventListener('click', fidoLogin); // Вход по аппаратному ключу FIDO2
document.getElementById('fidoBtn').addEventListener('click', showFidoArea); // Управление аппаратными ключами
document.getElementById('doFidoAddBtn').addEventListener('click', fidoAddKey); // Привязка нового ключа
document.getElementById('closeFidoBtn').addEventListener('click', (e) => { // Возврат из управления ключами
    e.preventDefault();
    updateElements([['fidoStatus', 'textContent', '']]);
    switchTo(['loginArea', 'settingsArea', 'actionsArea']);
});
// Кнопку входа по ключу показываем, только если браузер вообще умеет WebAuthn
if (fidoIsSupported()) document.getElementById('btnFidoLogin').classList.remove('hidden');
document.addEventListener("keydown", escHandler, {capture: true}); // обработка для нажатия ESC
document.addEventListener("keydown", saveHotkeyHandler); // Ctrl+S / Ctrl+Enter в редакторе — сохранить
document.getElementById('btnDeleteNote').addEventListener('click', onBtnDeleteNoteClick); // Удаление — только из режима правки
window.addEventListener('message', handoffRequestHandler); // Новая вкладка просит фразу
initNoteLinkMenu(); // Правый клик, средняя кнопка на ссылках на заметки
initEditDirtyTracking(); // Отслеживание несохранённых изменений в форме правки
initVisualViewportVars(); // Липкие панели над экранной клавиатурой (iOS)

document.getElementById('editTitleInput').addEventListener("keydown", e => {
    if (e.key === "Enter") {
        e.preventDefault();
    }
});

document.getElementById('editTagsInput').addEventListener("keydown", e => {
    if (e.key === "Enter") {
        e.preventDefault();
    }
});

// ============================================================================================================
// ===================== Инициализация. Выполняется разово при загрузке страницы ==============================
// ============================================================================================================

document.getElementById('version').textContent = client_version;

// Сборки внизу страницы. Разные номера — браузер или CDN отдали один из файлов из старого кеша
const buildHtml = document.getElementById('buildHtml');
const buildJs = document.getElementById('buildJs');
if (buildHtml && buildJs) {
    buildJs.textContent = client_build;
    if (buildHtml.textContent !== client_build) buildJs.classList.add('color-red');
}

// === Сохранение и загрузка выбранного пользователем сервера
const selectApiServer = document.getElementById('apiServer');
if(selectApiServer) {
    let savedApiServer = localStorageGet('apiServer');
// Проверяем, что бы значение из localStorage было корректным. Если его нет среди options - используем дефолтное, то что selected в options
    if (savedApiServer && [...selectApiServer.options].some(o => o.value === savedApiServer)) {
        selectApiServer.value = savedApiServer;
    } else {
        localStorageSet('apiServer', selectApiServer.value);
    }
    selectApiServer.dispatchEvent(new Event('change', {bubbles: true})); // имитируем событие
}

// === Сохранение и загрузка настройки "Отладка"
debugIsOn = (localStorageGet('enableDebug') === '1'); // восстановим глобальную переменную
document.getElementById('enableDebug').checked = debugIsOn; // установим / снимем галочку в форме настроек
if (debugIsOn) { // покажем форму отладки при загрузке страницы
    document.getElementById('debugToggle').classList.remove('hidden');
}

// === Восстановление настройки "простые пароли"
unsafePassphrase = (localStorageGet('unsafePassphrase') === '1'); // восстановим глобальную переменную
document.getElementById('unsafePassphrase').checked = unsafePassphrase; // установим / снимем галочку в форме настроек

// === Сохранение и загрузка настройки "Включить Text Tools"
enableTools = (localStorageGet('enableTools') === '1'); // восстановим глобальную переменную
document.getElementById('enableTools').checked = enableTools; // установим / снимем галочку в форме настроек
updateSettingTools(); // спрячем / покажем кнопку в зависимости от настроек


// === Пробуем восстановить сохраненный секрет и выполнить автоматический логин
// Сценарий: если пользователь включил "Сохранить секретную фразу", то в localStorage.encData
// лежит фраза, зашифрованная ключом, который выдаёт биометрия (WebAuthn PRF).
// Ключ нигде не хранится — он каждый раз заново выводится аутентификатором,
// поэтому без успешной биометрии значение encData бесполезно.
const checkboxSavePassphrase = document.getElementById('savePassphrase');
// IIFE, потому что верхнеуровневый await недоступен: скрипт подключён как обычный (не module).
(async () => {
    settingSavePassphrase = localStorageGet('savePassphrase');
    checkboxSavePassphrase.checked = (settingSavePassphrase === '1');

    // Вкладка открыта из другой вкладки SMemo: фразу передаст она, биометрия не нужна
    if (location.hash === '#handoff' && await loginByHandoff()) return;

    let savedPassphrase;
    // Попробуем расшифровать passphrase из localStorage, если включено сохранение
    if (settingSavePassphrase === '1') {
        const enc = localStorageGet("encData");
        if (enc) {
            try {
                /** @type {ArrayBuffer} */
                let bioKey = await getBioKeyFromUser();
                const aesKey = await crypto.subtle.importKey("raw", bioKey, "AES-GCM", false, ["encrypt", "decrypt"]);
                const decrypted = await decryptText(enc, aesKey);
                // decryptText при ошибке не бросает исключение, а возвращает строку-маркер.
                // Её нельзя принимать за фразу: иначе автологин пойдёт с текстом
                // "[Corrupted data / invalid key]" и может предложить зарегистрировать новый аккаунт.
                // Сохранённая фраза в этом случае бесполезна — удаляем её, после ручного входа
                // doLogin() сохранит фразу заново.
                if (decrypted === '[Corrupted data]' || decrypted === '[Corrupted data / invalid key]') {
                    console.warn('Сохранённую фразу не удалось расшифровать ключом биометрии, удаляем encData');
                    localStorageRemove('encData');
                } else {
                    savedPassphrase = decrypted;
                    console.log('debug: passphrase расшифрована');
                }
            } catch (e) {
                console.log('debug: ошибка получения ключа');
                // ошибка получения ключа / расшифровки, покажем форму логина
                switchTo('loginArea');
            }
        } else {
            console.log('debug: encData не найден в localStorage!');
        }
    }

    // Автоматический вход
    if (savedPassphrase) {
        document.getElementById('passphrase').value = savedPassphrase; // Вставляем фразу в форму
        document.getElementById('passphrase').dispatchEvent(new Event('input', {bubbles: true})); // что бы сработал вызов updateSecretIcons
        evaluatePassphrase('passphrase', 'progress'); // посчитаем "сложность" пароля
        await doLogin(savedPassphrase, true);
    } else {
        switchTo('loginArea');
    }
})();

// Запускаем некоторые функции после загрузки DOM.
// Этим инициализациям нужен полностью построенный DOM: автодополнение вычисляет
// координаты поля ввода, чтобы позиционировать выпадающий список.
document.addEventListener('DOMContentLoaded', () => {
    initPasswordToggles(); // значки для просмотра паролей
    initTagAutocomplete('searchQuery'); // Подключаем подсказки автозавершения для поиска
    initTagAutocomplete('editTagsInput'); // Подключаем подсказки автозавершения для тегов
});

// ============================================================================================================
// ===================== Функции обработчиков =================================================================
// ============================================================================================================

/**
 * Обработчик смены сервера в выпадающем списке.
 * Запоминает выбор в localStorage и переносит цвет выбранного <option> на сам <select>
 * (иначе в большинстве браузеров подсветка резервных серверов не видна в свёрнутом состоянии).
 * Вызывается как обработчик события, поэтому `this` — это элемент <select>.
 * @this {HTMLSelectElement}
 * @returns {void}
 */
function updateApiServer() {
    localStorageSet('apiServer', this.value);
    const selectedOption = this.options[this.selectedIndex];
    const computedStyle = window.getComputedStyle(selectedOption);
    this.style.backgroundColor = computedStyle.backgroundColor;
    this.style.color = computedStyle.color;
}
/**
 * Глобальная обработка клавиш: Escape (закрыть текущую форму) и F2 (правка открытой заметки).
 * Удаление заметки с клавиатуры намеренно не поддерживается — только кнопкой в режиме правки.
 *
 * Роутера в приложении нет, поэтому «что делать по Esc» определяется по текущей активной
 * области {@link activeArea}: обработчик просто эмулирует клик по соответствующей кнопке
 * закрытия. Навешан с {capture: true}, чтобы отработать раньше обработчиков внутри форм.
 *
 * @param {KeyboardEvent} event
 * @returns {void}
 */
function escHandler(event) {
    // Открыто меню внутренней ссылки — Esc закрывает только его, заметка остаётся
    if (event.key === "Escape" && closeNoteLinkMenu()) {
        event.preventDefault();
        return;
    }
    if (activeArea === 'viewArea') {
        if (event.key === "Escape") {
            document.getElementById("btnActionClose").click();
            return;
        }
        if (event.key === "F2") {
            if (event.preventDefault) event.preventDefault();
            document.getElementById("btnActionEdit").click();
            return;
        }
    }
    if (activeArea === 'helpArea') {
        if (event.key === "Escape") {
            document.getElementById("closeHelpBtn").click();
            return;
        }
    }
    if (activeArea === 'importArea') {
        if (event.key === "Escape") {
            document.getElementById("closeImportBtn").click();
            return;
        }
    }
    if (activeArea === 'exportArea') {
        if (event.key === "Escape") {
            document.getElementById("closeExportBtn").click();
            return;
        }
    }
    if (activeArea === 'passwdArea') {
        if (event.key === "Escape" && document.getElementById("btnCancelPasswd").disabled === false) {
            document.getElementById("btnCancelPasswd").click();
            return;
        }
    }
    if (activeArea === 'loginArea') {
        if (event.key === "Escape" && !document.getElementById("settingsArea").classList.contains('hidden')) {
            updateElements([
                [['settingsArea', 'actionsArea'], 'classList', 'hidden', 'add']
            ]);
            return;
        }
    }
    if (activeArea === 'textArea') {
        if (event.key === "Escape") {
            document.getElementById("closeTextBtn").click();
            return;
        }
    }
    if (activeArea === 'fidoArea') {
        if (event.key === "Escape") {
            document.getElementById("closeFidoBtn").click();
            return;
        }
    }
    if (activeArea === 'restoreArea') {
        if (event.key === "Escape") {
            document.getElementById("closeRestoreBtn").click();
            return;
        }
    }
    if (activeArea === 'editArea') {
        if (event.key === "Escape") {
            // Открыт список подсказок тегов — первый Esc закрывает только его
            const box = document.getElementById('autocomplete-editTagsInput');
            if (event.target === document.getElementById('editTagsInput') && box && box.style.display !== 'none' && box.style.display !== '') {
                return;
            }
            requestCloseEditor();
            return;
        }
    }
    if (activeArea === 'searchArea') {
        if (event.key === "Escape") {
            if (document.getElementById('searchResultsList').textContent === '') return;
            const box = document.querySelector('.autocomplete-box');
            if (box && box.style.display !== 'none') {
                return;
            }
            document.getElementById("clearResultLink").click();
            // return; // если есть еще код ниже
        }
    }
}

// ============================================================================================================
// ===================== Кнопка «Назад» браузера ==============================================================
//
// Роутера нет, адрес страницы не меняется. Чтобы «Назад» не уводил со страницы, а закрывал
// открытую заметку / результаты поиска (как Esc), в историю добавляется не больше двух
// записей-заглушек {smemo: 1|2} — по числу открытых «слоёв» интерфейса, см. uiLevel().
//
// Записи добавляются только когда слоёв стало больше (это всегда ответ на клик или Enter —
// иначе Chrome помечает запись как «пропускаемую» и «Назад» перепрыгивает через неё).
// При закрытии кнопкой или Esc записи НЕ удаляются: лишняя заглушка просто переиспользуется
// при следующем открытии, а если закрывать уже нечего — popstate проходит её насквозь.

/**
 * Число открытых «слоёв» интерфейса, которые закрывает кнопка «Назад»:
 * 0 — главная (поиск без результатов), форма входа;
 * 1 — результаты поиска, заметка, открытая с главной, или служебная форма (справка, импорт…);
 * 2 — заметка (просмотр или правка) поверх результатов поиска.
 * @returns {number}
 */
function uiLevel() {
    switch (activeArea) {
        case 'searchArea':
        case 'viewArea':
        case 'editArea': {
            if (!isLoggedIn) return 0;
            const results = document.getElementById('searchResultsList').textContent !== '' ? 1 : 0;
            return activeArea === 'searchArea' ? results : results + 1;
        }
        case 'helpArea':
        case 'textArea':
        case 'importArea':
        case 'exportArea':
        case 'passwdArea':
        case 'fidoArea':
        case 'restoreArea':
            // Формы открываются с разных экранов и закрываются по Esc. Нужна хотя бы одна
            // заглушка, а уже существующие оставляем как есть, чтобы не плодить записи.
            return Math.max(1, histPos);
        default:
            return 0;
    }
}

/**
 * Добавляет в историю заглушки, если открытых слоёв стало больше, чем записей.
 * Вызывается после каждого переключения областей и отрисовки результатов поиска.
 * @returns {void}
 */
function historyPushUp() {
    if (histBusy) return;
    const level = uiLevel();
    while (histPos < level) {
        histPos++;
        history.pushState({smemo: histPos}, '');
    }
}

/**
 * Закрывает верхний слой интерфейса — то же, что нажатие Esc. Для результатов поиска
 * дополнительно прячется список подсказок тегов (Esc закрыл бы сначала только его).
 * @returns {void}
 */
function closeTopLayer() {
    if (activeArea === 'searchArea') {
        document.querySelectorAll('.autocomplete-box').forEach(box => box.style.display = 'none');
        const link = document.getElementById('clearResultLink');
        if (link) link.click();
        return;
    }
    escHandler({key: 'Escape'});
}

// «Назад» / «Вперёд» браузера в пределах наших заглушек
window.addEventListener('popstate', (e) => {
    const target = Math.min(2, Number(e.state && e.state.smemo) || 0);
    const steps = histPos - target;
    histPos = target;
    if (steps <= 0) return; // «Вперёд»: что было открыто, по истории не восстанавливаем (её не храним)

    if (uiLevel() === 0) {
        // Закрывать нечего — остались лишние заглушки. Ведём себя как обычный «Назад».
        history.go(-(target + 1));
        return;
    }

    histBusy = true;
    try {
        for (let i = 0; i < steps && uiLevel() > 0; i++) closeTopLayer();
    } finally {
        histBusy = false;
    }
    // Если слой не закрылся (отказ в «Закрыть форму?») или под ним оказалось больше
    // слоёв, чем осталось записей, — восстановим заглушки.
    historyPushUp();
});

// Подтверждение ухода со страницы после входа — защита от случайной перезагрузки (F5, Ctrl+R),
// закрытия вкладки, перехода на другой сайт или «Назад», когда закрывать уже нечего.
// На форме входа не спрашиваем: терять там нечего. Текст диалога браузер показывает свой.
window.addEventListener('beforeunload', (e) => {
    if (isLoggedIn) {
        e.preventDefault();
        e.returnValue = '';
    }
});

/**
 * Действие выполняемое для "выхода" из системы
 * удаление сохраненной секретной фразы, ключей, флагов, визуальные изменения в интерфейсе и т.д.
 * @param e
 */
function onBtnLogoutClick(e) {
    e.preventDefault();
    localStorageRemove('encData');
    login = false;
    secretKey = false;
    aesKey = false;
    ENC = false;
    isLoggedIn = false;
    textAesKey = undefined; // в Text Tools мог быть скопирован ключ аккаунта
    cleanupRestore(); // забываем разобранный файл бекапа
    updateElements([
        [['passphrase', 'textPassphrase', 'exportTextArea'], 'value', ''],
        ['btnLogout', 'classList', 'hidden', 'add'],
        [['passwdBtn', 'fidoBtn', 'exportBtn', 'importBtn', 'backupBtn', 'restoreBtn', 'reindexBtn', 'terminateAccountBtn'], 'disabled', true],
        // debug: в панели отладки остаются secretKey и тексты запросов
        [['secretIcons', 'secretIcons2', 'secretIcons3', 'textAreaIcons', 'debug'], 'textContent', ''],
        ['progress', 'style.width', '0%'],
    ]);
}

/**
 * Расшифровка произвольного текста в инструменте «Text Tools».
 * Использует {@link textAesKey} — ключ, выведенный из ОТДЕЛЬНОЙ фразы, введённой в этой же
 * форме, а не из фразы аккаунта. Результат подменяет содержимое текстового поля.
 * @param {Event} e
 * @returns {Promise<void>}
 */
async function handlerDecryptText(e) {
    e.preventDefault();
    const area = document.getElementById('encodeTextArea');
    if (area.value === '') {
        return;
    }
    const decryptedText = await decryptText(area.value, textAesKey);
    if (decryptedText === '[Corrupted data / invalid key]') {
        alert('Указанная секретная фраза не подходит для расшифровки этого текста!');
        return;
    } else if (decryptedText === '[Corrupted data]') {
        alert('Ошибка, похоже текст для расшифровки поврежден!');
        return;
    }
    area.value = decryptedText;
}

/**
 * Полное удаление аккаунта: регистрации и всех заметок.
 * Заметки удаляются на стороне БД каскадом по внешнему ключу notes.user -> users.login,
 * поэтому серверу достаточно одной операции `terminate`.
 * Действие необратимо, поэтому запрашивается два подтверждения подряд.
 * @param {Event} event
 * @returns {Promise<void>}
 */
async function handlerTerminateAccount(event) {
    event.preventDefault();
    if (!isLoggedIn || !login) {
        alert(messagePleaseLoginFirst);
        return;
    }
    if (confirm('Удаление аккаунта\n\nВы собираетесь безвозвратно удалить все ваши записи и регистрацию на сервере\n\nЭто действие не может быть отменено, все данные будут удалены без возможности восстановления\n\n\nХотите продолжить?')) {
        if (confirm('Последнее предупреждение. Вы уверены?')) {
            const res = await sendRequest('terminate', {}, apiUrl, login, secretKey);
            if (res && typeof res === 'object' && res.ok === true) {
                alert('Ваша регистрация и все данные удалены с сервера');
                localStorageRemove('dataChanged_' + login.slice(-3));
                localStorageRemove('lastBackupDate_' + login.slice(-3));
                localStorageRemove('lastWarningDate_' + login.slice(-3));
                // Аккаунта больше нет — приводим интерфейс в состояние «выход выполнен»,
                // иначе isLoggedIn остаётся true и кнопки действий активны
                document.getElementById('btnLogout').click();
                switchTo('loginArea');
            } else {
                showError('Удаление данных', res);
            }
        }
    }
}

/**
 * Устанавливает глобальную переменную settingSavePassphrase, инициирует активацию биометрии, охраняет полученный credId и записывает настройку в localStorage
 * Сама фраза шифруется и сохраняется только по doLogin()
 * @returns {Promise<void>}
 */
async function updateSettingSavePassphrase() {
    settingSavePassphrase = (this.checked) ? '1' : '0';
    if (!localStorageSet('savePassphrase', settingSavePassphrase)) {
        alert('Локальное хранилище не доступно, сохранить фразу не получится!');
        settingSavePassphrase = '0';
        checkboxSavePassphrase.checked = false;
        checkboxSavePassphrase.disabled = true;
    }

    if (settingSavePassphrase === '1') {
        // Проверяем и активируем биометрию
        let credId = localStorageGet("credId");

        if (credId) {
            // Проверяем сохраненные данные
            const res = await getBioKeyFromUser();
            // Устройство не поддерживает PRF: getBioKeyFromUser() уже отключил настройку
            // и сообщил пользователю — повторно регистрировать passkey бессмысленно.
            if (settingSavePassphrase !== '1') return;
            if (res === false) {
                console.warn("Проверка регистрации биометрии не удалась, удаляем сохраненный credId");
                // Удалим сохраненные данные биометрии
                localStorageRemove('credId');
                localStorageRemove('salt');
                localStorageRemove('encData');
                credId = false;
            }
        }

        if (!credId) {
            credId = await registerCredential();
            if (!credId) {
                // Не удалось активировать биометрию!
                alert('Не удалось активировать биометрию. Фраза не будет сохранена');
                checkboxSavePassphrase.checked = false;
                settingSavePassphrase = '0';
                localStorageSet('savePassphrase','0');
            }
        }
    } else {
        // пользователь снял галочку. Удалим сохраненную фразу, но оставим регистрацию биометрии
        localStorageRemove('encData'); // Удалим фразу из хранилища
    }
}

/**
 * Переключает глобальный флаг enableTools и записывает значение в localStorage
 * @returns void
 */
function updateSettingTools() {
    if (this instanceof HTMLElement) { // вызов через обработчик события
        const v = (this.checked) ? '1' : '0';
        if (!localStorageSet('enableTools', v)) {
            alert(messageStorageUnavailable);
        }
        enableTools = (v === '1'); // обновим глобальную переменную
    }
    // Дальше общий код и для event и для прямого вызова
    // обновим видимость элемента
    const btn = document.getElementById('btnTextArea');
    if (enableTools) {
        btn.classList.remove('hidden');
    } else {
        btn.classList.add('hidden');
    }
}

/**
 * Переключает глобальный флаг "отладка включена" и показывает / скрывает переключатель панели отладки
 * @returns {Promise<void>}
 */
async function updateSettingDebug() {
    const v = (this.checked) ? '1' : '0';
    if (!localStorageSet('enableDebug', v)) {
        alert(messageStorageUnavailable);
    }
    debugIsOn = (v === '1'); // обновим глобальную переменную
    if (debugIsOn) {
        updateElements([
            [['debugToggle'], 'classList', 'hidden', 'remove'],
        ]);
    } else {
        updateElements([
            [['debugToggle', 'debug'], 'classList', 'hidden', 'add'],
        ]);
    }
}

/**
 * Сворачивает / разворачивает панель отладки
 * @returns {Promise<void>}
 */
async function debugToggle() {
    const debug = document.getElementById('debug');
    const isHidden = debug.classList.contains('hidden');
    debug.classList.toggle('hidden', !isHidden);
    this.textContent = isHidden ? 'Отладка ▲' : 'Отладка ▼';
}

/**
 * Обновляет глобальную переменную unsafePassphrase и записывает настройку в localStorage
 * @returns {Promise<void>}
 */
async function updateSettingUnsafePassphrase() {
    const v = (this.checked) ? '1' : '0';
    if (!localStorageSet('unsafePassphrase', v)) {
        alert(messageStorageUnavailable);
    }
    unsafePassphrase = (v === '1'); // обновим глобальную переменную
}

/**
 * Показывает форму для шифрования / расшифровки произвольного текста с любой парольной фразой
 * @param e event
 */
function onBtnTextAreaClick(e) {
    e.preventDefault();
    const textPassphrase = document.getElementById('textPassphrase');
    if (textPassphrase.value === '') {
        textPassphrase.value = document.getElementById('passphrase').value;
        document.getElementById('textAreaIcons').textContent = document.getElementById('secretIcons').textContent;
        textAesKey = aesKey;
    }
    switchTo(['textArea']);
}


// ============================================================================================================
// ===================== Остальные общие и вспомогательные функции ============================================
// ===================== универсальные функции вынесены в main.js  ============================================


// Обработчик кликов по тегам при просмотре статьи.
// Делегирование на document: теги отрисовываются динамически в viewNote(), поэтому вешать
// обработчик на сами элементы бессмысленно. Событие pointerup (а не click) выбрано ради
// одинакового поведения мыши и тача.
document.addEventListener('pointerup', event => {
    if (event.pointerType === 'mouse' && event.button !== 0) return; // реагируем только на ЛКМ
    const span = event.target.closest('span.tag-label');
    if (!span) return;
    document.getElementById('searchQuery').value = span.textContent.trim();
    switchTo(['searchArea','loginInfo']);
    document.getElementById('searchBtn').click();
});

// === Help show ===
document.getElementById('btnHelpArea').onclick = (e) => {
    e.preventDefault();
    const lastArea= sessionStorageGet('lastSwitch');
    if(lastArea && lastArea !== 'helpArea'){
        sessionStorageSet('helpReturn',lastArea); // запомним куда возвращаться при закрытии справки
    }
    switchTo(['helpArea']);
}

// === Help Close button
document.getElementById('closeHelpBtn').onclick = (e) => {
    e.preventDefault();
    const lastArea = sessionStorageGet('helpReturn');
    if(lastArea && lastArea !== 'searchArea'){
        switchTo([lastArea]);
    }
    else{
        switchTo(['searchArea', 'loginInfo']);
    }
}

// === crypt / decrypt text показываем иконки при вводе passphrase ===
document.getElementById('textPassphrase').addEventListener('input', async function () {
    let icons = '';
    if (this.value) icons = sha256ToIcons(await sha256(this.value), 4);
    document.getElementById('textAreaIcons').textContent = icons; // выводим результат
});

// Пересчёт ключа для Text Tools. Слушаем 'change', а не 'input': genKeys() выполняет
// 100 000 итераций PBKDF2 и на каждое нажатие клавиши её вызывать нельзя.
// Из четырёх возвращаемых значений нужен только третий элемент — aesKey.
document.getElementById('textPassphrase').addEventListener('change', async function () {
    [, , textAesKey] = await genKeys(this.value); // Получаем новый ключ для шифрования текста
    //console.log('New textAesKey from '+this.value);
});

// === Close crypt / decrypt text form ===
document.getElementById('closeTextBtn').onclick = (e) => {
    e.preventDefault();
    //document.getElementById('encodeTextArea').value = ''; // очистка формы
    switchTo(['searchArea', 'loginInfo']);
    document.getElementById('searchQuery').focus();
}

// === Crypt text ===
document.getElementById('doEncodeTextBtn').onclick = async (e) => {
    e.preventDefault();
    const area = document.getElementById('encodeTextArea');
    if (area.value === '') {
        return;
    }
    area.value = await encryptText(area.value, textAesKey);
}

// === Copy text btn ===
document.getElementById('copyTextBtn').onclick = async (e) => {
    e.preventDefault();
    const area = document.getElementById('encodeTextArea');
    await navigator.clipboard.writeText(area.value);
}

// === Paste text btn ===
document.getElementById('pasteTextBtn').onclick = async (e) => {
    e.preventDefault();
    const area = document.getElementById('encodeTextArea');
    area.value = await navigator.clipboard.readText();
}

// === Clear text btn ===
document.getElementById('clearTextBtn').onclick = (e) => {
    e.preventDefault();
    document.getElementById('encodeTextArea').value = '';
}

// === System settings ===
// Ссылка работает как переключатель: если блок действий уже показан — сворачиваем настройки,
// иначе разворачиваем. Текст самой ссылки меняется соответственно.
document.getElementById('lnkSettings').onclick = (e) => {
    e.preventDefault();
    if(document.getElementById('actionsArea').classList.contains('hidden')===false){
        updateElements(
            ['lnkSettings','textContent','Настройки ']
        );
        switchTo(['loginArea']);
    }
    else {
        updateElements(
            ['lnkSettings','textContent','Закрыть настройки']
        );
        switchTo(['loginArea', 'settingsArea', 'actionsArea']);
    }
}

// === Login Settings ===
document.getElementById('lnkLogout').onclick = (e) => {
    e.preventDefault();
    updateElements([[['searchResultsList'], 'textContent', '']]); // очистим результаты поиска
    switchTo("loginArea");
}


// === Passwd show form ===
document.getElementById('passwdBtn').onclick = async (e) => {
    e.preventDefault();
    if (!isLoggedIn || !login) {
        alert(messagePleaseLoginFirst);
        return;
    }
    document.getElementById('passphrase1').value = document.getElementById('passphrase').value;
    document.getElementById('passphrase1').dispatchEvent(new Event('input', {bubbles: true}));
    switchTo("passwdArea");
}

// === Passwd Close button
document.getElementById('btnCancelPasswd').onclick = (e) => {
    e.preventDefault();
    updateElements([
        [['passphrase1', 'passphrase2'], 'value', ''],
        [['secretIcons4'], 'textContent', ''],
    ]);
    switchTo(['loginArea', 'settingsArea', 'actionsArea']);
}

// === Passwd process
document.getElementById('btnDoPasswd').onclick = async (e) => {
    e.preventDefault();
    if (!isLoggedIn || !login) {
        alert(messagePleaseLoginFirst);
        return;
    }

    const newPassphrase = document.getElementById('passphrase2').value;

    if (newPassphrase === '') {
        alert('Введите новую секретную фразу!');
        return false;
    }

    if (newPassphrase === document.getElementById('passphrase1').value) {
        alert('Новая фраза должна отличаться от старой!');
        return false;
    }

    if (!confirm('Важно: процедура изменение парольной фразы:\n\n1. Создаем аккаунт с новым ключом\n2. Получаем зашифрованные данные со старого аккаунта\n3. Расшифровуем полученные данные\n4. Шифруем данные с новым ключом\n5. Удаляем все существующие данные в НОВОМ аккаунте (если есть)\n6. Загружаем зашифрованные данные в новый аккаунт.\n7. Удаляем старый аккаунт со всеми данными\n\nРекомендуем сейчас прервать процесс и сохранить резервную копию, если вы этого не сделали ранее.\n\nЕсли резервная копия у вас уже есть - нажмите ОК, иначе Отмена')) {
        return;
    }

    // проверяем вход (и выполняем регистрацию если нужно) с новым логином
    const [newLogin, newSecretKey, newAesKey, newENC] = await genKeys(newPassphrase);
    if (debugIsOn) console.log(`Passwd from ${login} to ${newLogin} with key ${newSecretKey}`);
    // Если новый аккаунт создан здесь и процедура прервалась — его нужно удалить, а не оставлять пустым
    let newAccountCreated = false;
    const dropNewAccount = async () => {
        if (newAccountCreated) await sendRequest('terminate', {}, apiUrl, newLogin, newSecretKey);
    };

    let res = await sendRequest('login', {}, apiUrl, newLogin, newSecretKey);
    if (res && typeof res === 'object' && res.ok === true) {
        if (debugIsOn) console.log(`Вход выполнен на ${apiUrl} как ${newLogin}, записей в базе: ${res.records}`);
        if (res.records > 0) {
            if (!confirm(`Внимание: в аккаунте С НОВОЙ фразой сейчас уже есть ${res.records} записей\n\n Они будут УДАЛЕНЫ!\n\nХотите продолжить?`)) {
                return;
            }
        }
    } else if (res && typeof res === 'object' && res.error === 'user_not_registered') {
        if (res.signup === 1) {
            if (!await doSignup(apiUrl, newLogin, newSecretKey, {noConfirm: true})) {
                // Ошибка регистрации
                return false;
            }
            newAccountCreated = true;
        } else {
            // Пользователь не зарегистрирован, регистрация не разрешена
            alert("Не получается создать нового пользователя, т.к. сервер не разрешает новые регистрации");
            if (debugIsOn) console.warn(`Пользователь ${newLogin} с ключом ${newSecretKey} не существует на сервере ${apiUrl}. Регистрация не доступна.`);
            return false;
        }
    } else {
        showError("Login error", res);
        return false;
    }

    let totalCount, importedRecords;

    let btn = document.getElementById('btnDoPasswd');
    // Заблокируем кнопку на время обработки
    updateElements([
        [['btnDoPasswd', 'btnCancelPasswd'], 'disabled', true],
        ['btnDoPasswd', 'textContent', 'Обработка...'],
        ['btnDoPasswd', 'classList', 'actionBtn', 'remove']
    ]);

    // экспорт данных со старого логина
    /**
     * @typedef {Object} backupResponse
     * @property {string} filecontent
     * @property {boolean} ok
     * @property {string} filename
     * @property {number} count
     */

    /** @type {backupResponse} */
    res = await sendRequest('backup', {}, apiUrl, login, secretKey);
    if (res && typeof res === 'object' && res.ok === true) {
        const u8 = base64ToUint8(res.filecontent);
        let text = await ungzip(u8);
        try {
            text = JSON.parse(text);
        } catch (e) {
            console.warn('Invalid JSON:', text.slice(0, 300) + '...');
            alert('Ошибка обработки, не валидный JSON в бекапе данных!');
            await dropNewAccount();
            resetPasswdBtn();
            return;
        }

        totalCount = res.count; // Всего записей для переноса
        btn.textContent = `Обработка: 0 из ${totalCount}`;


        let i = 0;
        const data = []; // массив со всеми записями для загрузки на сервер через passwd
        for (const n of text.content) {
            i++;
            // Расшифровка полученных данных
            const title = await decryptText(n.rtitle, aesKey);
            const tags = await decryptText(n.rtags, aesKey);
            const body = await decryptText(n.content, aesKey);

            // Повреждённую запись нельзя молча перешифровать: строка-маркер стала бы её текстом,
            // а старый аккаунт с оригиналом затем удаляется. Прерываем процедуру.
            if ([title, tags, body].some(s => s === '[Corrupted data]' || s === '[Corrupted data / invalid key]')) {
                alert(`Запись #${n.uid} не расшифровывается текущей фразой (повреждена).\n\nСмена фразы прервана, ваша секретная фраза остается прежней.\n\nСначала проверьте данные через «Скачать бекап»`);
                await dropNewAccount();
                resetPasswdBtn();
                return false;
            }

            // Добавляем запись в новый логин
            // Кодируем данные и добавляем в список
            data.push({
                uid: n.uid,
                title: await newENC.encodeForIndex(title),
                rtitle: await encryptText(title, newAesKey),
                content: await encryptText(body, newAesKey),
                tags: await newENC.encodeForIndex(expandTags(tags)), // индекс заново строится из rtags, где части составных тегов не хранятся
                rtags: await encryptText(tags, newAesKey),
                date_created: n.date_created,
                date_modified: n.date_modified
            });

            // обновим процент выполнения
            btn.textContent = `Обработка: ${i} из ${totalCount}`;
        }

        // Загрузка результатов на сервер
        btn.textContent = `Загрузка новых данных на сервер...`;
        const b64content = base64encode(JSON.stringify(data));
        res = await sendRequest('restore', {content: b64content, passwd: true}, apiUrl, newLogin, newSecretKey);
        if (res && typeof res === 'object' && res.ok === true) {
            importedRecords = res.rows;
        } else {
            showError('Не удалось загрузить новые данные на сервер\n\nВсе сделанные изменения отменены, ваша секретная фраза остается прежней!\n\nдетали ошибки: [op=restore]', res);
            await dropNewAccount(); // созданный пустой аккаунт не оставляем
            resetPasswdBtn(); // разблокируем кнопки
            return false;
        }
        btn.textContent = `Обработка завершена`;

        // Аппаратные ключи привязаны к старому аккаунту (в их «коробках» лежит старая фраза)
        // и удалятся вместе с ним каскадом. Перепривязать их автоматически нельзя — для этого
        // нужен каждый физический ключ, поэтому только сообщаем пользователю.
        const fidoListRes = await sendRequest('fido_list', {}, apiUrl, login, secretKey);
        const fidoKeysLost = (fidoListRes && fidoListRes.ok === true && Array.isArray(fidoListRes.keys)) ? fidoListRes.keys.length : 0;

        // удаление старого логина и всех данных если все записи перенесены в новый
        res = await sendRequest('terminate', {}, apiUrl, login, secretKey);
        if (res && typeof res === 'object' && res.ok === true) {
            if (debugIsOn) console.warn(`Аккаунт ${login} удален`)
        } else {
            showError('Ошибка удаления старых данных:', res);
        }
        const fidoNote = fidoKeysLost ? `\n\nПривязки ключей безопасности (${fidoKeysLost} шт.) удалены вместе с прежним аккаунтом — привяжите ключи заново в настройках.` : '';
        alert(`Секретная фраза изменена\n\nОбработано записей: ${importedRecords} из ${totalCount} шт.\n\nПрежний аккаунт и все его данные удалены.${fidoNote}\n\nСейчас будет выполнен вход с новой парольной фразой`);
        localStorageSet('dataChanged_' + newLogin.slice(-3), 'true'); // есть измененные данные для бекапа
        localStorageRemove('dataChanged_' + login.slice(-3));
        localStorageRemove('lastBackupDate_' + login.slice(-3));
        localStorageRemove('lastWarningDate_' + login.slice(-3));
        updateElements([
            [['passphrase1', 'passphrase2'], 'value', ''],
            [['secretIcons3', 'secretIcons4'], 'textContent', ''],
            [['passphrase'], 'value', newPassphrase], // обновим passphrase в интерфейсе
            ['progress2', 'style.width', '0%'],
        ]);
        resetPasswdBtn();
        document.getElementById('passphrase').dispatchEvent(new Event('input', {bubbles: true}));
        await doLogin(newPassphrase);

    } else {
        showError('Не удалось получить данные для расшифровки\n\nВаша секретная фраза остается прежней!\n\nдетали ошибки: [op=backup]', res);
        await dropNewAccount(); // созданный пустой аккаунт не оставляем
        resetPasswdBtn(); // разблокируем кнопки
        return false;
    }
}

/**
 * Возвращает кнопки формы смены фразы в исходное состояние.
 * Вызывается на каждом выходе из процедуры смены фразы, в том числе по ошибке,
 * иначе кнопка останется заблокированной с текстом «Обработка...».
 * @returns {void}
 */
function resetPasswdBtn() {
    updateElements([
        [['btnDoPasswd', 'btnCancelPasswd'], 'disabled', false],
        ['btnDoPasswd', 'classList', 'actionBtn', 'add'],
        ['btnDoPasswd', 'textContent', 'Изменить секретную фразу'],
    ]);
}

// === Переиндексация тегов ===
/**
 * Заново строит поисковый индекс тегов (поле tags) у ВСЕХ записей аккаунта.
 *
 * Зачем: составной тег («май_2025») находится поиском по частям только если при записи
 * индекс был построен через {@link expandTags}. У записей, созданных до появления
 * expandTags, пришедших импортом JSON или пересозданных сменой фразы в старых версиях
 * клиента, в индексе лежит только тег целиком — FULLTEXT считает «_» частью слова,
 * и по «май» или «2025» такая запись не находится.
 *
 * Как: backup → расшифровка rtags → encodeForIndex(expandTags(...)) → restore с флагом
 * passwd=true в тот же аккаунт (тот же механизм, что при смене фразы: подпись сервера не
 * нужна, uid и даты сохраняются). На сервере restore — одна транзакция: при любой ошибке
 * данные остаются прежними. Заголовок, тело, rtitle и rtags передаются без изменений.
 *
 * Если ни у одной записи индекс не изменился — restore не выполняется вовсе.
 * @param {Event} e
 * @returns {Promise<void>}
 */
document.getElementById('reindexBtn').onclick = async (e) => {
    e.preventDefault();
    if (!isLoggedIn || !login) {
        alert(messagePleaseLoginFirst);
        return;
    }
    if (!confirm('Переиндексация тегов\n\nПоисковый индекс тегов всех записей будет построен заново, чтобы составные теги (например «май_2025») находились поиском по любой части («май», «2025»).\n\nСодержимое записей, их номера и даты не меняются.\n\nНе редактируйте записи на других устройствах, пока идёт переиндексация: изменения, сделанные в это время, будут потеряны.\n\nХотите продолжить?')) {
        return;
    }

    const btn = document.getElementById('reindexBtn');
    const btnText = btn.textContent;
    updateElements([
        [['reindexBtn', 'passwdBtn', 'importBtn', 'restoreBtn', 'terminateAccountBtn'], 'disabled', true],
        ['reindexBtn', 'textContent', 'Получение данных...'],
    ]);
    const resetBtn = () => updateElements([
        [['reindexBtn', 'passwdBtn', 'importBtn', 'restoreBtn', 'terminateAccountBtn'], 'disabled', !isLoggedIn],
        ['reindexBtn', 'textContent', btnText],
    ]);

    try {
        let res = await sendRequest('backup', {}, apiUrl, login, secretKey);
        if (!res || typeof res !== 'object' || res.ok !== true) {
            showError('Не удалось получить данные для переиндексации\n\nДанные не изменены.\n\nдетали ошибки: [op=backup]', res);
            return;
        }

        let backup;
        try {
            backup = JSON.parse(await ungzip(base64ToUint8(res.filecontent)));
        } catch (err) {
            console.warn('reindex: invalid backup JSON', err);
            alert('Ошибка обработки: сервер вернул некорректные данные.\n\nДанные не изменены.');
            return;
        }
        const rows = (backup && Array.isArray(backup.content)) ? backup.content : null;
        if (!rows) {
            alert('Ошибка обработки: в ответе сервера нет списка записей.\n\nДанные не изменены.');
            return;
        }
        if (rows.length === 0) {
            alert('В аккаунте нет записей — переиндексировать нечего.');
            return;
        }

        const data = [];
        const tooLong = []; // uid записей, у которых развёрнутый индекс не влез в поле tags
        let changed = 0;
        let i = 0;
        for (const n of rows) {
            i++;
            btn.textContent = `Обработка: ${i} из ${rows.length}`;

            const tags = await decryptText(n.rtags, aesKey);
            // Повреждённую запись не трогаем и всю процедуру прерываем: restore заменяет все
            // записи разом, а «пропустить» одну из них значило бы её удалить.
            if (tags === '[Corrupted data]' || tags === '[Corrupted data / invalid key]') {
                alert(`Теги записи #${n.uid} не расшифровываются текущей фразой (запись повреждена).\n\nПереиндексация прервана, данные не изменены.`);
                return;
            }

            let newTags = await ENC.encodeForIndex(expandTags(tags));
            // Лимиты поля tags на сервере: 4..1024 символа. Развёрнутый индекс длиннее
            // исходного; если он не влезает — оставляем индекс без разворота, чтобы
            // restore не упал на всей пачке.
            if (newTags.length > 1024) {
                tooLong.push(n.uid);
                newTags = await ENC.encodeForIndex(tags);
            }
            if (newTags.length < 4 || newTags.length > 1024) newTags = n.tags;

            if (newTags !== n.tags) changed++;
            data.push({
                uid: n.uid,
                title: n.title,
                rtitle: n.rtitle,
                content: n.content,
                tags: newTags,
                rtags: n.rtags,
                date_created: n.date_created,
                date_modified: n.date_modified
            });
        }

        const tooLongNote = tooLong.length ? `\n\nУ записей ${tooLong.map(u => '#' + u).join(', ')} слишком много тегов: части составных тегов не поместились в индекс, они ищутся только по тегу целиком.` : '';

        if (changed === 0) {
            alert(`Индекс всех записей (${rows.length} шт.) уже актуален, изменения не требуются.${tooLongNote}`);
            return;
        }

        btn.textContent = 'Загрузка на сервер...';
        const b64content = base64encode(JSON.stringify(data));
        res = await sendRequest('restore', {content: b64content, passwd: true}, apiUrl, login, secretKey);
        if (res && typeof res === 'object' && res.ok === true) {
            alert(`Переиндексация завершена\n\nИндекс обновлён у ${changed} из ${rows.length} записей.${tooLongNote}`);
        } else {
            showError('Не удалось сохранить новый индекс на сервере\n\nДанные не изменены.\n\nдетали ошибки: [op=restore]', res);
        }
    } finally {
        resetBtn();
    }
};

// === Restore backup show form ===
document.getElementById('restoreBtn').onclick = async (e) => {
    e.preventDefault();
    if (!isLoggedIn || !login) {
        alert(messagePleaseLoginFirst);
        return;
    }
    switchTo("restoreArea");
}
// === Restore backup Close button
document.getElementById('closeRestoreBtn').onclick = (e) => {
    e.preventDefault();
    // очистка данных
    updateElements([['fileInputBackup', 'value', '']]);
    cleanupRestore();
    switchTo(['loginArea', 'settingsArea', 'actionsArea']);
}

/**
 * Разобранное содержимое выбранного файла бекапа: {date, rows, signature, content[]}.
 * Заполняется при выборе файла и используется кнопками «Восстановить» и «Расшифровать».
 * @type {{date?: string, rows?: number, signature?: string, content?: Array<Object>}|string|undefined}
 */
let restoreContent = '';

// === Restore file load
document.getElementById('fileInputBackup').addEventListener('change', async (e) => {
    // очистка
    cleanupRestore();

    const file = e.target.files[0];
    if (!file) {
        return;
    }

    const info = document.getElementById('backupInfo');
    const name = file.name;
    const ext = name.split('.').pop().toLowerCase();

    let text;

    if (ext === 'gz') {
        // извлечем текст из архива
        try {
            const arrayBuffer = await file.arrayBuffer();
            text = await ungzip(arrayBuffer);
        } catch (err) {
            info.textContent = ('Ошибка: не удалось извлечь данных из GZIP архива. Вероятно, архив поврежден!');
            e.target.value = '';
            return false;
        }
    } else if (ext === 'json' || ext === 'txt') {
        // загружен текстовый JSON
        text = await file.text();
    } else {
        info.textContent = ('Ошибка: архив должен быть в формате xxxxx.json.gz (сжатый) или xxxxx.json (текстовый)');
        e.target.value = '';
        return false;
    }

    /** @type {{date?:string, rows?:number, signature?:string, content?:string}} */
    let data;

    try {
        data = JSON.parse(text);
    } catch (err) {
        info.textContent = ('Ошибка: не удалось разобрать данные JSON!');
        e.target.value = '';
        return false;
    }

    if (!data.date || !data.rows || !data.signature || !data.content || !Array.isArray(data.content) || data.content.length === 0) {
        info.textContent = ('Ошибка: Не удалось распознать структуру архива');
        e.target.value = '';
        return false;
    }

    // Проверка парольной фразы: берём СЛУЧАЙНУЮ запись из архива и пробуем расшифровать её
    // заголовок текущим ключом. Случайная, а не первая, — чтобы повреждение одной конкретной
    // записи не выдавалось раз за разом за «неподходящую фразу».
    const recNum = rand(0, data.content.length - 1);
    const testText = await decryptText(data.content[recNum].rtitle, aesKey);
    if (testText === '[Corrupted data]' || testText === '[Corrupted data / invalid key]') {
        info.textContent = ('Ошибка: ваша текущая парольная фраза не подходит для этого бекапа!');
        e.target.value = '';
        return;
    }

    let sizeName = 'КБ';
    let sizeDivider = 1024;
    const contentLength = new TextEncoder().encode(text).length;
    if (contentLength > 1024 * 1024) {
        sizeName = 'МБ';
        sizeDivider = 1024 * 1024;
    }
    const contentSize = Math.round(contentLength / sizeDivider * 100) / 100;
    const serverMaxSize = Math.round(serverMaxInput / sizeDivider * 100) / 100;
    const checkSize = (contentSize < serverMaxSize) ? 'OK' : 'ERROR';


    info.textContent = `Файл: ${name}\nДата создания: ${data.date}\nЗаписей: ${data.content.length} шт.\nРазмер: ${contentSize}${sizeName} (${checkSize}, сервер принимает до ${serverMaxSize}${sizeName})\nПодпись: ` + data.signature.slice(0, 6) + "..." + data.signature.slice(-6);
    restoreContent = data; // сохраним данные для последующей обработки
    updateElements([
        [['doRestoreBtn', 'doDecryptBtn'], 'disabled', false],
        ['doRestoreBtn', 'classList', 'actionBtn', 'add']
    ]);
});

// === Decrypt backup process
document.getElementById('doDecryptBtn').onclick = async (e) => {
    e.preventDefault();
    if (!isLoggedIn || !login) {
        alert(messagePleaseLoginFirst);
        return;
    }
    if (!confirm('Экспорт данных\n\nВыбранный архив будет расшифрован и вы сможете сохранить все записи из него в JSON (текстовом) формате\n\nХотите продолжить?')) {
        return;
    }

    const data = [];
    for (const n of restoreContent.content) {
        data.push({
            id: n.uid,
            date_modified: n.date_modified,
            title: await decryptText(n.rtitle, aesKey),
            tags: await decryptText(n.rtags, aesKey),
            text: await decryptText(n.content, aesKey)
        });
    }
    document.getElementById('exportTextArea').value = JSON.stringify(data, null, 2); // заполним textarea
    exportCopied = false;

    // очистка
    cleanupRestore();
    switchTo('exportArea');
}

/**
 * Сбрасывает состояние формы восстановления бекапа: забывает разобранный файл
 * и блокирует кнопки действий, чтобы нельзя было применить уже неактуальные данные.
 * @returns {void}
 */
function cleanupRestore() {
    restoreContent = '';
    updateElements([
        [['doRestoreBtn', 'doDecryptBtn'], 'disabled', true],
        [['doRestoreBtn'], 'classList', 'actionBtn', 'remove'],
        ['backupInfo', 'textContent', 'файл бекапа не выбран'],
    ]);
}

// === Restore backup process
document.getElementById('doRestoreBtn').onclick = async (e) => {
    e.preventDefault();
    if (!isLoggedIn || !login) {
        alert(messagePleaseLoginFirst);
        return;
    }
    if (!restoreContent || typeof restoreContent !== 'object' || !restoreContent.signature || !Array.isArray(restoreContent.content) || restoreContent.content.length === 0) {
        alert('Сначала выберите файл бекапа для восстановления!');
        return;
    }

    if (!confirm('Восстановление бекапа\n\nВосстановление бекапа сначала УДАЛИТ все ваши текущие данные, а затем загрузит на сервер данные из архива\n\nХотите продолжить?')) {
        return;
    }

    const b64content = base64encode(JSON.stringify(restoreContent.content));
    const res = await sendRequest('restore', {
        content: b64content,
        backup_sign: restoreContent.signature
    }, apiUrl, login, secretKey);
    if (res && typeof res === 'object' && res.ok === true) {
        alert(`Восстановлено записей (${res.rows} шт.) выполнено`);
        document.getElementById('closeRestoreBtn').click();
    } else {
        showError('Восстановление бекапа', res);
    }
}

// === Import data show form ===
document.getElementById('importBtn').onclick = async (e) => {
    e.preventDefault();
    if (!isLoggedIn || !login) {
        alert(messagePleaseLoginFirst);
        return;
    }
    switchTo("importArea");
}

// === Import file load
document.getElementById('fileInput').addEventListener('change', async (event) => {
    const file = event.target.files[0];
    if (!file) return;
    document.getElementById('importTextArea').value = await file.text();
});

// === Import data process
document.getElementById('doImportBtn').onclick = async (e) => {
    e.preventDefault();
    if (!isLoggedIn || !login) {
        alert(messagePleaseLoginFirst);
        return;
    }
    const jsonStr = document.getElementById('importTextArea').value || '';
    if (jsonStr === '') {
        alert('Загрузите ваши данные JSON для импорта');
        return;
    }
    let arr = [];
    // Преобразуем строку в объект
    try {
        arr = JSON.parse(jsonStr);
    } catch (err) {
        console.error('json parse error:', err);
        alert('Не удалось разобрать данные JSON. Проверьте целостность и корректность данных.');
        return;
    }
    if (!Array.isArray(arr)) {
        alert('Ожидается JSON-массив записей вида [{"title": ..., "tags": ..., "text": ...}, ...]');
        return;
    }

    let importedRecords = 0;
    let errorRecords = 0;
    const totalRecords = arr.length;
    if (!confirm('Найдено записей: ' + totalRecords + 'шт. \n\nОни будут добавлены к вашим записям\n\nХотите продолжить?')) {
        return;
    }

    const results = document.getElementById('importLog');
    results.classList.remove('hidden');

    results.textContent = `Всего записей: ${totalRecords}\n\nНачинаем импорт:\n`;
    let i = 0;

    for (const item of arr) {
        i++;

        // Запись без обязательных строковых полей пропускаем, а не падаем посреди импорта
        if (!item || typeof item !== 'object' || typeof item.title !== 'string' || typeof item.tags !== 'string' || typeof item.text !== 'string') {
            results.textContent = results.textContent + `${i}. ERROR! - запись пропущена: нет строковых полей title / tags / text\n`;
            errorRecords++;
            continue;
        }

        item.tags = item.tags.replace(/[\s,]+$/, ""); // trim для тегов, удалим лишнюю запятую в конце если есть

        // Кодируем данные
        const encTitle = await ENC.encodeForIndex(item.title);
        const encTags = await ENC.encodeForIndex(expandTags(item.tags));
        const rEncText = await encryptText(item.text, aesKey);
        const rEncTitle = await encryptText(item.title, aesKey);
        const rEncTags = await encryptText(item.tags, aesKey);
        const operation = 'add';
        const id = '';

        // Отправляем запрос на сервер
        const res = await sendRequest(operation, {
                id,
                title: encTitle,
                tags: encTags,
                text: rEncText,
                rtitle: rEncTitle,
                rtags: rEncTags
            },
            apiUrl,
            login,
            secretKey);
        if (res.ok && res.id) {
            results.textContent = results.textContent + `${i}. ID: ${res.id} - ${item.title}\n`;
            importedRecords++;
        } else {
            results.textContent = results.textContent + `${i}. ERROR! - ${item.title}\n`;
            errorRecords++;
            showError("Импорт:", res);
        }
    }
    results.textContent = results.textContent + `Импорт завершен\n\nУспешно: ${importedRecords} из ${totalRecords}\nОшибок: ${errorRecords}\n\n`;
    localStorageSet('dataChanged_' + login.slice(-3), 'true'); // для предупреждения о бекапе
}

// === Import data Close button
document.getElementById('closeImportBtn').onclick = (e) => {
    e.preventDefault();
    updateElements([
        ['importTextArea', 'value', ''], // очистка формы
        ['importLog', 'textContent', ''],
        ['importLog', 'classList', 'hidden', 'add'],
    ]);
    switchTo(['loginArea', 'settingsArea', 'actionsArea']);
}

document.getElementById('pasteImportBtn')?.addEventListener('click', async () => {
    const textarea = document.getElementById('importTextArea');
    if (!textarea) return;
    try {
        textarea.value = await navigator.clipboard.readText();
    } catch (err) {
        console.error('Не удалось вставить из буфера обмена:', err);
    }
});

// Backup data
document.getElementById('backupBtn').onclick = async (e) => {
    e.preventDefault();
    if (!isLoggedIn || !login) {
        alert(messagePleaseLoginFirst);
        return;
    }
    if (confirm('Резервное копирование\n\nВаши данные будут сохранены с сервера в зашифрованном виде, одним файлом.\n\nЭтот файл можно использовать как резервную копию для восстановления данных в будущем, а так же расшифровать и экспортировать как текст (JSON)\n\nХотите создать бекап?')) {
        /**
         * @typedef {Object} backupResponse
         * @property {string} filecontent
         * @property {boolean} ok
         * @property {string} filename
         */

        /** @type {backupResponse} */
        const res = await sendRequest('backup', {}, apiUrl, login, secretKey);
        if (res && typeof res === 'object' && res.ok === true) {

            // Проверка целостности данных в бекапе.
            // Сервер отдаёт уже зашифрованные записи и не может проверить их читаемость,
            // поэтому клиент распаковывает архив и пробует расшифровать КАЖДУЮ запись
            // текущим ключом, а затем сверяет количество с заявленным сервером.
            // Пользователь должен узнать о повреждении сейчас, а не при восстановлении.
            const u8 = base64ToUint8(res.filecontent);
            let text = await ungzip(u8);
            try {
                text = JSON.parse(text);
            } catch (e) {
                console.warn('Invalid JSON:', text.slice(0, 300) + '...');
                alert('Ошибка обработки, не валидный JSON в бекапе данных!');
                return;
            }
            const backupCount = res.count; // Записей в бекапе по ответу сервера
            let okCount = 0;
            let errorCount = 0;
            for (const n of text.content) {
                // Расшифровка полученных данных
                const title = await decryptText(n.rtitle, aesKey);
                const tags = await decryptText(n.rtags, aesKey);
                const text = await decryptText(n.content, aesKey);
                const strings = [title, tags, text];
                const errors = ['[Corrupted data]', '[Corrupted data / invalid key]'];
                if (strings.some(s => errors.includes(s))) {
                    errorCount++; // Увеличиваем счетчик ошибок
                } else {
                    okCount++; // Увеличиваем счетчик ОК
                }
            }
            if (errorCount > 0) {
                alert(`Внимание!\n\nВ бекапе обнаружены поврежденные записи: ${errorCount} шт.`);
            }
            const backupCountReal = okCount + errorCount;
            if (backupCount !== backupCountReal) {
                alert(`внимание!\n\nОбнаружено несоответствие количества записей в бекапе!\n\nДолжно быть ${backupCount} шт, по факту ${backupCountReal} шт.`);
            }

            const blob = new Blob(
                [u8],
                {type: "application/gzip"}
            );

            // создаём временную ссылку на этот blob
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = res.filename;

            // "нажимаем" ссылку программно для инициации сохранения файла браузером
            document.body.appendChild(a);
            a.click();

            // очищаем за собой
            document.body.removeChild(a);
            URL.revokeObjectURL(url);

            // Записываем дату создания последнего бекапа в localStorage
            const now = new Date().toISOString();
            const suffix = login.slice(-3);
            localStorageSet('lastBackupDate_' + suffix, now);
            localStorageSet('lastWarningDate_' + suffix, now);
            localStorageRemove('dataChanged_' + suffix);
            if (debugIsOn) console.log('Дата последнего бэкапа сохранена в localStorage:', now);
        } else {
            showError('Backup', res);
        }
    }
}

/**
 * Признак того, что пользователь уже скопировал или сохранил результат экспорта.
 * Если нет — при закрытии формы запрашивается подтверждение, чтобы расшифрованные
 * данные не были потеряны по неосторожности.
 * @type {boolean}
 */
let exportCopied = false;

// === Export data ===
document.getElementById('exportBtn').onclick = async (e) => {
    e.preventDefault();
    if (!isLoggedIn || !login) {
        alert(messagePleaseLoginFirst);
        return;
    }
    if (confirm('Экспорт данных\n\nВсе ваши заметки будут загружены с сервера, расшифрованы и сохранены в JSON (текстовом) формате\n\nЕсли вы хотите создать безопасную резервную копию данных - вместо "экспорта" нажмите "Скачать бекап" .\n\nХотите продолжить экспорт?')) {
        const out = document.getElementById('exportTextArea');
        if (!out) {
            alert('Ошибка - не могу найти exportTextArea для вывода результатов');
            return;
        }

        /**
         * @typedef {Object} exportResponse
         * @property {{title: string, text: string, tags: string, date_modified: string}} results
         * @property {boolean} ok
         * @property {number} count
         */

        /** @type {exportResponse} */
        const res = await sendRequest('export', {}, apiUrl, login, secretKey);
        if (res && typeof res === 'object' && res.ok === true) {
            if (!res.results || !res.results.length || !res.count) {
                alert('Ни одной записи для экспорта не найдено');
                return;
            }
            const data = [];
            for (const n of res.results) {
                data.push({
                    id: n.id,
                    date_modified: n.date_modified,
                    title: await decryptText(n.title, aesKey),
                    tags: await decryptText(n.tags, aesKey),
                    text: await decryptText(n.text, aesKey)
                });
            }
            out.value = JSON.stringify(data, null, 2); // заполним textarea
            exportCopied = false;
            switchTo("exportArea");
        } else {
            showError('Экспорт данных', res);
        }
    }
}

// === Export data Close button
document.getElementById('closeExportBtn').onclick = (e) => {
    e.preventDefault();
    if (exportCopied || confirm('Вы скопировали / сохранили данные?')) {
        document.getElementById('exportTextArea').value = ''; // очистка формы
        switchTo(['loginArea', 'settingsArea', 'actionsArea']);
    }
}

// === Export data Copy button
document.getElementById('copyExportBtn')?.addEventListener('click', async () => {
    const txt = document.getElementById('exportTextArea')?.value || '';
    try {
        await navigator.clipboard.writeText(txt);
    } catch (err) {
        console.error('Не удалось скопировать в буфер обмена:', err);
        alert('Не удалось скопировать в буфер обмена. Воспользуйтесь кнопкой «Сохранить в файл»');
        return;
    }
    alert('Скопировано\n\nСохраните данные (например в TXT файл) для дальнейшего использования');
    exportCopied = true;
});

// Export data Save button
document.getElementById('saveExportBtn').addEventListener('click', () => {
    const text = document.getElementById('exportTextArea').value || '';
    const filename = 'export_data.txt';

    // создаём Blob (объект файла)
    const blob = new Blob([text], {type: 'text/plain;charset=utf-8'});

    // создаём временную ссылку на этот blob
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;

    // «нажимаем» ссылку программно
    document.body.appendChild(a);
    a.click();
    exportCopied = true;

    // очищаем за собой
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
});

// === Логин ===
document.getElementById('loginForm').addEventListener('submit', async e => {
    e.preventDefault();
    let passphrase = document.getElementById('passphrase').value;
    if (!passphrase) {
        alert('Секретная фраза не найдена!');
        return;
    }
    await doLogin(passphrase);
});

// === Поиск ===
document.getElementById('searchForm').addEventListener('submit', async e => {
    e.preventDefault();

    const rawQuery = document.getElementById('searchQuery').value;
    const query = rawQuery.replace(/[\s,]+$/, ""); // Удалим запятую в конце
    if (!query) return;

    // Синтаксис "#123" — прямой переход к заметке по её uid, без обращения к поиску
    if (/^#\d{1,5}$/.test(query)) {
        // Пользователь ввел идентификатор записи, откроем сразу заметку
        document.getElementById('searchQuery').value = '';
        await viewNote(query.slice(1));
        return;
    }

    document.getElementById('searchQuery').blur();

    // Спецзапросы «показать всё». 'dct' — это «все», набранное в латинской раскладке:
    // частая опечатка, поэтому обрабатывается наравне с остальными.
    // Все прочие запросы кодируются тем же кодировщиком, что и сохранённые заголовки,
    // иначе FULLTEXT на сервере ничего не найдёт.
    const encodeSearchQuery = async (q) => {
        const allWords = ['все', 'всё', 'all', 'dct'];
        return allWords.includes(String(q).toLowerCase()) ? "ALL" : await ENC.encodeForIndex(q);
    };
    const encQuery = await encodeSearchQuery(query);

    // Сервер отвергает запрос короче 3 символов (см. $opExtra['search'] в api.php). Пустой
    // код получается, если все слова короче 3 букв — типично для запроса в неправильной
    // раскладке, где буквы х ъ ж э б ю ё превращаются в знаки препинания и выбрасываются
    // кодировщиком ("[kt," вместо "хлеб"). Такой запрос сразу не отправляем, а пробуем
    // другую раскладку.
    const encQueryValid = encQuery.length >= 3;
    let res = encQueryValid ? await sendRequest('search', {query: encQuery}, apiUrl, login, secretKey) : null;

    // Ничего не найдено — возможно, запрос набран не в той раскладке (ghbdtn вместо привет).
    // Пробуем тот же запрос, «перенабранный» в другой раскладке. Если по нему что-то нашлось —
    // считаем, что ошиблась именно раскладка: исправляем текст в поле поиска и показываем
    // найденное. Если нет — ведём себя как раньше (показываем исходный результат/ошибку).
    // Раскладку меняем у исходного текста (без обрезки запятой в конце): запятая — это «б»
    // в русской раскладке, и "[kt," должно стать "хлеб", а не "хле".
    const isEmptyResult = r => r && typeof r === 'object' && r.ok === true && (!r.results || !r.results.length);
    if (!encQueryValid || isEmptyResult(res)) {
        const altQuery = switchKeyboardLayout(rawQuery.replace(/\s+$/, '')).replace(/[\s,]+$/, '');
        if (altQuery && altQuery !== query) {
            const altEncQuery = await encodeSearchQuery(altQuery);
            if (altEncQuery.length >= 3 && altEncQuery !== encQuery) {
                const altRes = await sendRequest('search', {query: altEncQuery}, apiUrl, login, secretKey);
                if (altRes && typeof altRes === 'object' && altRes.ok === true && altRes.results && altRes.results.length) {
                    if (debugIsOn) console.log(`Поиск: "${query}" -> "${altQuery}" (исправлена раскладка)`);
                    document.getElementById('searchQuery').value = altQuery;
                    await showResults(altRes);
                    return;
                }
            }
        }
    }

    // Исходный запрос был слишком коротким и в другой раскладке ничего не нашлось —
    // отправляем его как раньше, чтобы пользователь увидел обычный ответ сервера.
    if (!res) res = await sendRequest('search', {query: encQuery}, apiUrl, login, secretKey);

    if (res && typeof res === 'object' && res.ok === true) {
        await showResults(res);
    } else {
        showError('search', res);
    }
});


/**
 * Полный вход в систему: вывод ключей из фразы, обращение к серверу, при необходимости —
 * регистрация нового аккаунта, и подготовка интерфейса.
 *
 * Отдельной «регистрации» в приложении нет: аккаунт однозначно определяется парольной
 * фразой, поэтому первый вход с новой фразой — это и есть создание аккаунта (если сервер
 * разрешает саморегистрацию). Как следствие, опечатка в фразе выглядит как «новый пустой
 * аккаунт», а не как ошибка входа — именно поэтому рядом с полем ввода показываются
 * иконки-отпечаток фразы ({@link sha256ToIcons}).
 *
 * @param {string} passphrase Парольная фраза пользователя.
 * @param {boolean} [doNotSave=false] Не перезаписывать сохранённую в localStorage фразу.
 *        Ставится в true при автологине: фраза только что оттуда прочитана, повторно
 *        шифровать её и лишний раз запрашивать биометрию не нужно.
 * @param {{skipScoreCheck?: boolean}} [options] skipScoreCheck — не проверять сложность фразы.
 *        Используется при входе по аппаратному ключу: фраза уже была принята при привязке
 *        ключа, а настройка «Разрешить простые фразы» на новом устройстве может отличаться.
 * @returns {Promise<boolean|void>} false — вход не выполнен; при успехе ничего не возвращает.
 */
async function doLogin(passphrase, doNotSave = false, options = {}) {
    // Проверка комплексности парольной фразы
    let minScore = 80;
    if (!options.skipScoreCheck && !unsafePassphrase && scorePassphrase < 80) {
        switchTo(['loginArea', 'settingsArea']);
        alert(`Сложность пароля слишком низкая - ${scorePassphrase}%, должно быть минимум ${minScore}%!\n\nЕсли вы хотите использовать слабые небезопасные пароли - отключите проверку в настройках\n\nРекомендации:\n- длинна - 15 и более символов\n- наличие букв разного регистра\n- наличие цифр\n- наличие спецсимволов (/.?!:&;#@*> и т.д.)\n- не менее 5 уникальных (разных) букв`);
        return false;
    }

    // Любая попытка входа сбрасывает предыдущую сессию: ниже перезаписываются login и ключи,
    // и при неудаче флаг isLoggedIn не должен остаться от прошлого аккаунта.
    isLoggedIn = false;

    apiUrl = selectApiServer.value;

    // Покажем название сервера
    const serverName = document.getElementById('server-name');
    serverName.textContent = selectApiServer.selectedOptions[0].text;
    const serverType = selectApiServer.options[selectApiServer.selectedIndex].getAttribute('data-type');
    if (serverType !== 'master') {
        serverName.classList.add('slave-server');
    } else {
        serverName.classList.remove('slave-server');
    }

    // Ключи выводятся ЛОКАЛЬНО, до любого обращения к сети: на сервер уйдут только
    // login и подпись, рассчитанная по secretKey. Сама фраза никуда не отправляется.
    [login, secretKey, aesKey, ENC] = await genKeys(passphrase); // установка глобальных переменных

    // Отладка
    if (debugIsOn) {
        const debug = document.getElementById('debug');
        debug.textContent = '';
        debug.textContent += `Login: ${login}\nSecret_key: ${secretKey}\n`;
    }

    // логин
    /**
     * @typedef {Object} LoginResponse
     * @property {boolean} ok
     * @property {number} records
     * @property {string} error
     * @property {number} signup
     * @property {string} v
     * @property {string} welcome_message
     * @property {number} max_input
     */

    /** @type {LoginResponse} */
    const res = await sendRequest('login', {}, apiUrl, login, secretKey);

    if (res && typeof res === 'object' && res.ok === true && res.v !== required_api_version) {
        alert(`Внимание: версия API (${res.v}) отличается от рекомендуемой (${required_api_version})!\n\nВозможны ошибки в работе`);
    }

    const lastServerUsed = sessionStorageGet('lastServerUsed');
    if (res.welcome_message && lastServerUsed !== apiUrl) {
        alert(res.welcome_message);
    }
    sessionStorageSet('lastServerUsed', apiUrl);

    if (res && typeof res === 'object' && res.ok === true) {
        if (debugIsOn) console.log(`Вход выполнен на ${apiUrl} как ${login}, записей в базе: ${res.records}`);

    } else if (res && typeof res === 'object' && res.error === 'user_not_registered') {
        if (res.signup === 1) {
            if (!await doSignup(apiUrl, login, secretKey)) {
                switchTo(['loginArea', 'settingsArea']);
                return false;
            }
        } else {
            // Пользователь не зарегистрирован, регистрация не разрешена
            alert(`Такой пользователь не зарегистрирован на сервере и сервер не разрешает новые регистрации\n\nДля регистрации сообщите администратору ваши\n- ID: ${login}\n- SecretKey: ${secretKey}\n\n(можно скопировать из данных отладки)`);
            if (debugIsOn) console.warn(`Пользователь ${login} с ключом ${secretKey} не существует на сервере ${apiUrl}. Регистрация не доступна.`);
            switchTo(['loginArea', 'settingsArea']);
            return false;
        }

    } else {
        showError("Login error", res);
        switchTo(['loginArea', 'settingsArea']);
        return false;
    }

    // Обновим максимальный размер запроса, если север его сообщает
    if (res.max_input) {
        serverMaxInput = res.max_input;
    }

    isLoggedIn = true; // установим флаг успешного логина

    // Сохраним введенную секретную фразу.
    // Делается только ПОСЛЕ успешного входа: нет смысла сохранять заведомо ошибочную фразу.
    // Ключ шифрования берётся из биометрии и нигде не сохраняется, поэтому encData
    // невозможно расшифровать ни на другом устройстве, ни без подтверждения пользователя.
    if (settingSavePassphrase === '1' && !doNotSave) {
        let bioKey;
        try {
            console.log('doLogin: Шифруем и сохраняем passphrase в localStorage');
            bioKey = await getBioKeyFromUser();

        } catch (e) {
            console.error('doLogin -> getBioKey: ' + e);
            console.error('doLogin: не удалось получить bioKey и зашифровать фразу для localStorage!')
        }

        if (bioKey) {
            const aesKey = await crypto.subtle.importKey("raw", bioKey, "AES-GCM", false, ["encrypt", "decrypt"]);
            let encryptedPassphrase = await encryptText(passphrase, aesKey);
            localStorageSet('encData', encryptedPassphrase);
            console.log('doLogin: записали зашифрованную фразу в encData в localStorage');
        }
    }

    // Изменения в интерфейсе после инициализации и логина
    updateElements([
        [['passwdBtn', 'fidoBtn', 'exportBtn', 'backupBtn', 'restoreBtn', 'reindexBtn', 'importBtn', 'terminateAccountBtn'], 'disabled', false],
        ['btnLogout', 'classList', 'hidden', 'remove'],
        ['searchQuery', 'value', ''] // очистка поля поиска
    ]);

    // Восстановление состояния после перезагрузки страницы (в том числе после того, как
    // мобильный браузер выгрузил вкладку из памяти): в sessionStorage лежит последняя
    // активная область и id открытой/редактируемой заметки. Сами данные там не хранятся.
    // Читаем ДО checkBackupDate(): та переключает области и перезаписала бы lastSwitch.
    let lastSwitch = sessionStorageGet('lastSwitch');
    let lastViewID = sessionStorageGet('lastViewID');
    let lastEditID = sessionStorageGet('lastEditID');

    // проверим и покажем предложение создать бекап, если есть данные
    if (res.records > 0) {
        await checkBackupDate();
    }

    switchTo(['searchArea', 'loginInfo']);
    document.getElementById('searchQuery').focus();

    // Восстановим последнее действие, если оно было
    if (lastSwitch === 'viewArea' && lastViewID) {
        // откроем заново просмотр заметки
        await viewNote(lastViewID);
    } else if (lastSwitch === 'editArea' && lastEditID) {
        // откроем заново форму редактирования
        await viewNote(lastEditID);
        document.getElementById('btnActionEdit').click();
    }
}

/**
 * Отрисовка результатов поиска.
 *
 * Сервер возвращает только id и ЗАШИФРОВАННЫЙ заголовок (поле rtitle под именем title),
 * поэтому каждый заголовок расшифровывается здесь, по одному. Заголовки вставляются
 * через textContent, а не innerHTML — расшифрованный текст является недоверенным вводом.
 *
 * @param {{results: Array<{id: number|string, title: string}>}} res Ответ операции `search`.
 * @returns {Promise<void>}
 */
async function showResults(res) {
    const container = document.getElementById('searchResultsList');
    container.classList.remove('hidden'); // покажем область результатов поиска

    container.innerHTML = "<div class='align-right'><a href='#' id='clearResultLink'>Очистить результаты <svg width=\"16\" height=\"16\" viewBox=\"0 0 16 16\" fill=\"currentColor\"><path d=\"M2.344 2.343h-.001a8 8 0 0 1 11.314 11.314A8.002 8.002 0 0 1 .234 10.089a8 8 0 0 1 2.11-7.746Zm1.06 10.253a6.5 6.5 0 1 0 9.108-9.275 6.5 6.5 0 0 0-9.108 9.275ZM6.03 4.97 8 6.94l1.97-1.97a.749.749 0 0 1 1.275.326.749.749 0 0 1-.215.734L9.06 8l1.97 1.97a.749.749 0 0 1-.326 1.275.749.749 0 0 1-.734-.215L8 9.06l-1.97 1.97a.749.749 0 0 1-1.275-.326.749.749 0 0 1 .215-.734L6.94 8 4.97 6.03a.751.751 0 0 1 .018-1.042.751.751 0 0 1 1.042-.018Z\"></path></svg></a></div>";
    const clearResultLink = document.getElementById('clearResultLink');
    if (clearResultLink) {
        clearResultLink.addEventListener('click', (event) => {
            event.preventDefault();
            document.getElementById('searchQuery').value = '';
            document.getElementById('searchQuery').focus();
            container.innerHTML = '';
            container.classList.add('hidden');
        });
    }
    historyPushUp(); // результаты поиска — отдельный слой для кнопки «Назад»

    if (!res || typeof res !== 'object' || !res.results || !res.results.length) {
        const empty = document.createElement('div');
        empty.className = 'note';
        empty.classList.add('align-center');
        empty.textContent = 'Ничего не найдено 🙁';
        container.appendChild(empty);
        return;
    }

    // Если результат только один - сразу покажем его (экономит пользователю лишний клик).
    // Список при этом не рисуем, а форму поиска очищаем кликом по «Очистить результаты»,
    // чтобы при возврате из заметки не показывался устаревший список.
    if (res.results.length === 1) {
        if (clearResultLink) clearResultLink.click();
        await viewNote(res.results[0].id);
        return;
    }

    // есть результаты поиска: заголовки расшифровываем параллельно, а не по одному
    const titles = await Promise.all(res.results.map(n => decryptText(n.title, aesKey)));
    res.results.forEach((n, i) => {
        const div = document.createElement('div');
        div.className = 'note';
        div.id = `note${n.id}`;
        const title = titles[i];
        const linkOpen = document.createElement('a');
        linkOpen.href = '#';
        linkOpen.className = 'action-link';
        linkOpen.dataset.id = n.id; // нужен меню и средней кнопке, см. initNoteLinkMenu()
        linkOpen.textContent = title;
        linkOpen.addEventListener('click', (e) => {
            e.preventDefault();
            if (e.ctrlKey || e.metaKey) {
                openNoteInNewTab(n.id);
            } else {
                viewNote(n.id);
            }
        });
        div.append(linkOpen);
        container.appendChild(div);
    });
}

// === Добавление ===
document.getElementById('btnNew').onclick = () => {
    updateElements([
        [['editId', 'editTitleInput', 'editTagsInput', 'editTextInput'], 'value', ''],
        [['editId', 'editTitleInput', 'editTagsInput', 'editTextInput'], 'defaultValue', ''],
        ['editTitle', 'textContent', 'Новая запись']
    ]);
    openEditor();
};

/** Есть ли в форме правки изменения, которые ещё не сохранены. @type {boolean} */
let editDirty = false;
/** Идёт сохранение заметки — повторная отправка формы игнорируется. @type {boolean} */
let editSaving = false;

/**
 * Открывает форму правки, уже заполненную данными (новая запись — пустая).
 * Общая точка входа для «Добавить запись», «Правка», F2 и восстановления после перезагрузки.
 *
 * Кнопка «Удалить запись» показывается только у сохранённой заметки (есть editId).
 * Фокус: у новой записи — в заголовок; у существующей — тоже, но только на устройствах
 * с мышью: на телефоне автофокус сразу открывал бы клавиатуру, закрывая половину текста,
 * хотя чаще правят тело, а не заголовок.
 * @returns {void}
 */
function openEditor() {
    const id = document.getElementById('editId').value;
    document.getElementById('btnDeleteNote').classList.toggle('hidden', !id);
    editDirty = false;
    setSaveButtonBusy(false);
    makeWysiwyg('editTextInput');
    switchTo('editArea');
    window.scrollTo(0, 0);
    const finePointer = window.matchMedia && window.matchMedia('(pointer: fine)').matches;
    if (!id || finePointer) document.getElementById('editTitleInput').focus({preventScroll: true});
}

/**
 * Есть ли несохранённые изменения: флаг ставят ввод, вставка и кнопки форматирования
 * (см. {@link initEditDirtyTracking}), заголовок и теги дополнительно сравниваются
 * с исходными значениями (их могло изменить автодополнение тегов без события input).
 * @returns {boolean}
 */
function isEditDirty() {
    const title = document.getElementById('editTitleInput');
    const tags = document.getElementById('editTagsInput');
    return editDirty || title.value !== title.defaultValue || tags.value !== tags.defaultValue;
}

/**
 * Навешивает отслеживание изменений на форму правки. Вызывается один раз при загрузке:
 * события всплывают до формы и из textarea, и из визуальной области редактора, которая
 * пересоздаётся при каждом открытии.
 * @returns {void}
 */
function initEditDirtyTracking() {
    const form = document.getElementById('editForm');
    const mark = () => { editDirty = true; };
    form.addEventListener('input', mark);
    form.addEventListener('paste', mark);
    form.addEventListener('drop', mark);
    form.addEventListener('click', e => {
        const btn = e.target.closest('.wysiwyg-toolbar button');
        if (btn && !btn.dataset.mode && !btn.classList.contains('hidden')) mark(); // ⌘ (режим исходника) текст не меняет
    });
}

/**
 * Закрыть форму правки по «Отменить», Esc или кнопке «Назад» браузера.
 * Подтверждение спрашивается только если что-то действительно изменено.
 * @returns {boolean} true — форма закрыта.
 */
function requestCloseEditor() {
    if (editSaving) return false;
    if (isEditDirty() && !confirm('Есть несохранённые изменения. Закрыть без сохранения?')) return false;
    closeEditor();
    return true;
}

/**
 * Закрывает форму правки без вопросов, отбрасывая изменения: к просмотру заметки,
 * а для новой записи — на главную.
 * @returns {void}
 */
function closeEditor() {
    document.getElementById('editForm').reset(); // отмена изменений в текст
    editDirty = false;
    const id = document.getElementById('editId').value;
    sessionStorageRemove('lastEditID');
    if (id) {
        switchTo('viewArea');
        sessionStorageSet('lastViewID', id);
    } else {
        switchTo(['searchArea', 'loginInfo']);
        if (!document.getElementById('searchQuery').value) {
            document.getElementById('searchQuery').focus();
        }
    }
}

// ==== Нажата кнопка Отмена на странице редактирования
document.getElementById('btnCancelEdit').onclick = () => requestCloseEditor();

/**
 * Ctrl+S / Cmd+S / Ctrl+Enter в форме правки — сохранить (вместо «Сохранить страницу» браузера).
 * requestSubmit() проходит тот же путь, что и кнопка: срабатывает и синхронизация
 * визуального редактора с textarea (обработчик submit в фазе захвата).
 * @param {KeyboardEvent} e
 * @returns {void}
 */
function saveHotkeyHandler(e) {
    if (activeArea !== 'editArea' || !(e.ctrlKey || e.metaKey) || e.altKey) return;
    const key = e.key.toLowerCase();
    if (key !== 's' && key !== 'ы' && e.key !== 'Enter') return;
    e.preventDefault();
    if (editSaving) return;
    const form = document.getElementById('editForm');
    if (form.requestSubmit) form.requestSubmit(document.getElementById('btnSaveEdit'));
    else document.getElementById('btnSaveEdit').click();
}

/**
 * Блокирует кнопку «Сохранить» на время шифрования и запроса, чтобы двойной тап
 * не создал две одинаковые записи.
 * @param {boolean} busy
 * @returns {void}
 */
function setSaveButtonBusy(busy) {
    const btn = document.getElementById('btnSaveEdit');
    btn.disabled = busy;
    btn.setAttribute('aria-busy', busy ? 'true' : 'false');
    btn.querySelector('.btn-label').textContent = busy ? 'Сохранение…' : 'Сохранить';
}

/**
 * Передаёт CSS смещение видимой области относительно страницы (переменная --vv-top).
 * На iOS при открытой клавиатуре видимая область «съезжает» внутри страницы, и прилипшие
 * к верху панели оказались бы выше экрана; со смещением они остаются у верхнего края.
 * На Android ту же задачу решает interactive-widget=resizes-content в meta viewport.
 * @returns {void}
 */
function initVisualViewportVars() {
    const vv = window.visualViewport;
    if (!vv) return;
    let scheduled = false;
    const update = () => {
        scheduled = false;
        // При обычной прокрутке и без масштабирования смещение 0 — панели ведут себя как обычные sticky
        const top = vv.scale > 1.01 ? 0 : Math.max(0, Math.round(vv.offsetTop));
        document.documentElement.style.setProperty('--vv-top', top + 'px');
    };
    const schedule = () => {
        if (!scheduled) {
            scheduled = true;
            requestAnimationFrame(update);
        }
    };
    vv.addEventListener('resize', schedule);
    vv.addEventListener('scroll', schedule);
    update();
}

// Обработка отправка формы добавления / редактирования записи
document.getElementById('editForm').onsubmit = async e => {
    e.preventDefault();
    if (editSaving) return; // уже сохраняем (двойной тап, Ctrl+S во время запроса)
    if (debugIsOn) console.log('submit form to server');
    const id = document.getElementById('editId').value;
    const title = document.getElementById('editTitleInput').value;
    let tags = document.getElementById('editTagsInput').value;
    const text = document.getElementById('editTextInput').value;

    tags = tags.replace(/[\s,]+$/, ""); // trim для тегов, удалим лишнюю запятую в конце если есть

    // Проверка, заполнены ли все поля: называем, какие именно, и ставим курсор в первое пустое
    const missing = [];
    if (!title.trim()) missing.push(['заголовок', 'editTitleInput']);
    if (!tags.trim()) missing.push(['теги', 'editTagsInput']);
    if (!text.trim()) missing.push(['текст', 'editTextInput']);
    if (missing.length) {
        alert('Все поля должны быть заполнены! Не заполнено: ' + missing.map(m => m[0]).join(', '));
        let field = document.getElementById(missing[0][1]);
        if (field.classList.contains('hidden')) field = field.parentNode.querySelector('.wysiwyg-editor') || field;
        field.focus();
        return;
    }

    editSaving = true;
    setSaveButtonBusy(true);
    try {
        await saveNote(id, title, tags, text);
    } finally {
        editSaving = false;
        setSaveButtonBusy(false);
    }
};

/**
 * Шифрует заметку и отправляет add/modify; при успехе показывает сохранённую заметку.
 * @param {string} id uid заметки или '' для новой.
 * @param {string} title
 * @param {string} tags
 * @param {string} text
 * @returns {Promise<void>}
 */
async function saveNote(id, title, tags, text) {

    // Кодируем данные
    const encTitle = await ENC.encodeForIndex(title);
    const encTags = await ENC.encodeForIndex(expandTags(tags));
    const rEncText = await encryptText(text, aesKey);
    const rEncTitle = await encryptText(title, aesKey);
    const rEncTags = await encryptText(tags, aesKey);
    const operation = id ? 'modify' : 'add';

    // Отправляем запрос на сервер
    const res = await sendRequest(operation, {
            id,
            title: encTitle,
            tags: encTags,
            text: rEncText,
            rtitle: rEncTitle,
            rtags: rEncTags
        },
        apiUrl,
        login,
        secretKey);
    if (res && typeof res === 'object' && res.ok === true && res.id) {
        localStorageSet('dataChanged_' + login.slice(-3), 'true'); // для предупреждения о бекапе
        // Изменения в форму добавления
        editDirty = false;
        sessionStorageRemove('lastEditID');
        await viewNote(res.id);
        return;
    }
    showError(operation, res);
}

// === Удаление ===
/**
 * Удаляет заметку на сервере и возвращает пользователя к результатам поиска.
 * Если в поле поиска остался запрос — поиск повторяется, чтобы удалённая запись
 * исчезла из списка.
 * @param {number|string} id uid заметки в рамках текущего пользователя.
 * @returns {Promise<void>}
 */
async function deleteNote(id) {
    if (!confirm("Удалить запись " + id + "?")) return;
    const res = await sendRequest('delete', {id}, apiUrl, login, secretKey);
    if (res && typeof res === 'object' && res.ok === true) {
        // Очищаем обе формы, чтобы от удалённой записи ничего не осталось
        editDirty = false;
        updateElements([
            [['editId', 'editTitleInput', 'editTagsInput', 'editTextInput'], 'value', ''],
            [['editId', 'editTitleInput', 'editTagsInput', 'editTextInput'], 'defaultValue', ''],
            [['viewTitle', 'viewContent', 'viewTags'], 'textContent', '']
        ]);
        sessionStorageRemove('lastEditID');
        switchTo(['searchArea', 'loginInfo']);
        if (document.getElementById('searchQuery').value) {
            document.getElementById('searchBtn').click();
        } else {
            document.getElementById('searchQuery').focus();
        }
        sessionStorageRemove('lastViewID'); // "Забудем" ID
    } else {
        showError('delete', res);
    }
}

/**
 * Кнопка «Удалить запись» в форме правки — единственное место, откуда можно удалить заметку.
 * @returns {Promise<void>}
 */
async function onBtnDeleteNoteClick() {
    const id = document.getElementById('editId').value;
    if (!id || editSaving) return;
    await deleteNote(id);
}


// === Просмотр и форма редактирования ===
/**
 * Загружает заметку с сервера, расшифровывает её и заполняет СРАЗУ ДВЕ формы:
 * просмотра и редактирования. Так сделано намеренно — переход «Правка» происходит
 * мгновенно, без повторного запроса и расшифровки.
 *
 * Значения записываются и в `value`, и в `defaultValue`: `defaultValue` задаёт точку,
 * к которой возвращает form.reset() по кнопке «Отменить».
 *
 * @param {number|string} id uid заметки в рамках текущего пользователя.
 * @returns {Promise<void>}
 */
async function viewNote(id) {

    /**
     * @typedef {Object} GetResponse
     * @property {{title: string, text: string, tags: string, date_modified: string}} note
     */

    /** @type {GetResponse} */
    const res = await sendRequest('get', {id}, apiUrl, login, secretKey);
    if (res && typeof res === 'object' && res.note && typeof res.note === 'object') {

        let noteDate = (res.note.date_modified) ? formatDate(res.note.date_modified, 'd.m.y H:i') : '';
        let noteContent = (res.note.content) ? await decryptText(res.note.content, aesKey) : '';
        let noteTitle = (res.note.rtitle) ? await decryptText(res.note.rtitle, aesKey) : '';
        let noteTags = (res.note.rtags) ? await decryptText(res.note.rtags, aesKey) : '';

        // Тело заметки хранится в BBCode-подобной разметке; в HTML оно превращается
        // только для отображения. В форму редактирования уходит исходный текст.
        let noteContentView = bbcodeToHtml(noteContent);

        // Заполняем форму редактирования
        document.getElementById('editTitle').textContent = `Правка записи #${id}`;
        document.getElementById('editId').defaultValue = id;
        document.getElementById('editTitleInput').defaultValue = noteTitle;
        document.getElementById('editTagsInput').defaultValue = noteTags;
        document.getElementById('editTextInput').defaultValue = noteContent;
        document.getElementById('editId').value = id;
        document.getElementById('editTitleInput').value = noteTitle;
        document.getElementById('editTagsInput').value = noteTags;
        document.getElementById('editTextInput').value = noteContent;

        // Заполняем форму просмотра
        document.getElementById('viewTitle').textContent = noteTitle;
        document.getElementById('viewContent').innerHTML = noteContentView;
        document.getElementById('viewDate').innerHTML = noteDate + ', ID <span id="aid">#' + id + '</span>';
        document.getElementById('aid').addEventListener('click', copyText); // Копирование ID заметки в буфер
        document.getElementById('viewTags').innerHTML = formatTags(noteTags, 'tag-label');

        // Кнопка закрытия
        document.getElementById('btnActionClose').onclick = () => {
            // очистим форму просмотра и редактирования
            updateElements([
                [['editId', 'editTitleInput', 'editTagsInput', 'editTextInput'], 'value', ''],
                [['editId', 'editTitleInput', 'editTagsInput', 'editTextInput'], 'defaultValue', ''],
                [['editTitle', 'viewTitle', 'viewContent', 'viewTags'], 'textContent', '']
            ]);
            // обновляем результаты поиска
            switchTo(['searchArea', 'loginInfo']);
            if (document.getElementById('searchQuery').value) {
                document.getElementById('searchBtn').click();
            } else {
                document.getElementById('searchQuery').focus();
            }
            sessionStorageRemove('lastViewID'); // "Забудем" ID
        }

        // Кнопка редактирования
        document.getElementById('btnActionEdit').onclick = () => {
            openEditor();
            sessionStorageRemove('lastViewID'); // "Забудем" ID
            sessionStorageSet('lastEditID', id);
        }

        // Активируем обработчик внутренних ссылок
        initInternalLinks();
        // Показываем форму просмотра
        switchTo('viewArea');

        // Сохраним id заметки на случай перезагрузки страницы
        sessionStorageSet('lastViewID', id);

    } else {
        showError('get', res);
    }

}

/**
 * Переключение «страниц» приложения.
 *
 * Роутера нет: все экраны присутствуют в DOM одновременно и различаются наличием класса
 * `hidden`. Функция показывает переданные области и гарантированно прячет все остальные
 * из списка ниже. Список зашит в коде намеренно — так области, не участвующие в
 * переключении (например, панель отладки), остаются нетронутыми.
 *
 * ВАЖНО: добавили новую область в index.html — допишите её id в массив `ids`,
 * иначе она не будет скрываться при переходах.
 *
 * @param {string|string[]} activeIds Один id или список id областей, которые надо показать.
 *        Первый элемент считается «главной» областью и запоминается в {@link activeArea}
 *        и в sessionStorage для восстановления состояния и работы Esc.
 * @returns {void}
 */
function switchTo(activeIds) {
    if (debugIsOn) console.log('switchTo ' + activeIds);
    closeNoteLinkMenu();
    // Список всех id, с которыми работает функция
    const ids = ["viewArea", "searchArea", "editArea", "loginArea", "helpArea", "actionsArea", "settingsArea", "exportArea", "importArea", "loginInfo", "passwdArea", "textArea", "restoreArea", "fidoArea"];

    // Преобразуем параметр в массив, если это не массив
    const activeList = Array.isArray(activeIds) ? activeIds : [activeIds];

    // Пройтись по списку и скрыть все элементы
    ids.forEach(id => {
        const el = document.getElementById(id);
        if (el) {
            // Если этот id присутствует в списке активных — показываем, иначе скрываем
            if (activeList.includes(id)) {
                el.classList.remove('hidden');
            } else {
                el.classList.add('hidden');
            }
        }
    });

    activeArea = activeList[0] || ''; // установим флаг какая область сейчас активна

    // Запомнить последние активные области
    sessionStorageSet('lastSwitch', activeList[0] || '');

    historyPushUp(); // заглушки в истории для кнопки «Назад», если открылся новый слой
}

/**
 * Переводит бинарный буфер в шестнадцатеричную строку нижнего регистра.
 * @param {ArrayBuffer|Uint8Array} buf
 * @returns {string} Строка длиной 2 * длина буфера.
 */
function bytesToHex(buf) {
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * SHA-256 от UTF-8 строки.
 * @param {string} str
 * @returns {Promise<string>} Хеш в hex (64 символа).
 */
async function sha256(str) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
    return bytesToHex(buf);
}

/** Таблица эмодзи для {@link sha256ToIcons}. Вынесена из функции: та вызывается на каждое нажатие клавиши в поле фразы. */
const ICON_CATEGORIES = [ // Животные (36)
    ["🐱", "🐶", "🐭", "🐰", "🦊", "🐼", "🐨", "🐯", "🦁", "🐷", "🐸", "🐵", "🦉", "🦅", "🦆", "🦋", "🐠", "🦈",
        "🐺", "🦬", "🐮", "🐑", "🐐", "🐎", "🦄", "🐍", "🦎", "🦖", "🦕", "🐙", "🦀", "🦞", "🦩", "🐧", "🦢", "🦜", "🦝"],

    // Природа (36)
    ["🌵", "🌲", "🌴", "🌸", "🌻", "🌼", "🍁", "🍄", "⛰️", "🏔️", "🏝️", "🏜️", "🌞", "🌙", "⭐", "⚡", "🔥", "💎",
        "🌱", "🌿", "☘️", "🍂", "🌪️", "🌈", "❄️", "💧", "🌊", "⛅", "🌖", "🌋", "🪨", "🌾", "🏞️", "🪵", "🪴", "🫧"],

    // Еда (36)
    ["🍎", "🍐", "🍊", "🍋", "🍉", "🍇", "🍓", "🍒", "🥝", "🥑", "🌽", "🍔", "🍟", "🍕", "🥐", "🍩", "🍪", "🍯",
        "🍌", "🍑", "🥭", "🍍", "🍗", "🍖", "🥓", "🌭", "🍣", "🍤", "🍜", "🍝", "🥗", "🥨", "🌮", "🌯", "🍰", "🍫"],

    // Предметы (36)
    ["💡", "🔧", "🛠", "🔨", "🔑", "🔒", "🧲", "📦", "📌", "📎", "📍", "🖊️", "📘", "📕", "📚", "🧭", "🧱", "🪚",
        "🔍", "🖋️", "🖱️", "⌨️", "💾", "🖨️", "🧮", "📏", "📐", "📂", "📁", "🧰", "🗜️", "🪛", "🧪", "🧫", "🧬", "📡"],

    // Транспорт (36)
    ["🚗", "🚕", "🚙", "🚌", "🚎", "🏎️", "🚓", "🚑", "🚒", "🚜", "🚛", "🚚", "🚐", "✈️", "🚁", "🚤", "⛵", "🚀",
        "🛶", "🚂", "🚆", "🚄", "🚇", "🚈", "🚉", "🛻", "🚍", "🛵", "🏍️", "🛴", "🚲", "🚡", "🚠", "🚝", "🛸", "🛥️"],

    // Развлечения и символы (36)
    ["🎯", "🎲", "🎮", "🧩", "🏆", "🎵", "🎧", "🎷", "🎺", "🎻", "🎸", "🎹", "📀", "🎥", "🎬", "🎪", "🎭", "🀄",
        "🎳", "🎱", "🥇", "🥈", "🥉", "🎽", "🎤", "🎼", "🪗", "🥁", "📸", "📹", "🎨", "🎟️", "🎡", "🎢", "🎠", "🎋"]];

/**
 * Превращает хеш парольной фразы в набор эмодзи — визуальный «отпечаток» фразы.
 *
 * Зачем это нужно: аккаунт однозначно задаётся фразой, поэтому опечатка приводит не к
 * ошибке входа, а к попаданию в другой (пустой) аккаунт. Одинаковые иконки при каждом
 * входе позволяют пользователю убедиться, что он ввёл именно свою фразу, ещё до отправки
 * чего-либо на сервер. Сама фраза при этом не раскрывается.
 *
 * Алгоритм: для каждой позиции берутся 4 hex-символа хеша на выбор категории и ещё 4
 * (со сдвигом на 16 символов) на выбор иконки внутри категории; при коллизии иконка
 * сдвигается вперёд по списку, чтобы все символы в наборе были разными.
 *
 * @param {string} hash Хеш в hex; ожидается ровно 64 символа.
 * @param {number} [iconCount=4] Сколько иконок вернуть.
 * @returns {string} Строка из эмодзи, либо "🐱🐱🐱🐱" если длина хеша неожиданная.
 */
function sha256ToIcons(hash, iconCount = 4) {
    if (hash.length !== 64) return "🐱🐱🐱🐱";

    const result = [];
    const used = new Set();

    for (let i = 0; i < iconCount; i++) {
        // Берём по 4 символа для категории
        const catPart = hash.slice(i * 4, i * 4 + 4);
        const catNum = parseInt(catPart, 16);
        const categoryIndex = catNum % ICON_CATEGORIES.length;
        const category = ICON_CATEGORIES[categoryIndex];

        // Берём по 4 символа для иконки (со сдвигом)
        const iconPart = hash.slice((i * 4 + 16) % 64, (i * 4 + 20) % 64);
        const iconNum = parseInt(iconPart, 16);
        let idx = iconNum % category.length;

        // Уникальность строго по итоговой строке
        let attempts = 0;
        while (used.has(`${categoryIndex}-${idx}`) && attempts < category.length) {
            idx = (idx + 1) % category.length;
            attempts++;
        }

        used.add(`${categoryIndex}-${idx}`);
        result.push(category[idx]);
    }

    return result.join("");
}


// =============================================================================================
// ==== ДЕТЕРМИНИРОВАННОЕ КОДИРОВАНИЕ (поисковый индекс) ========================================
// =============================================================================================
// Задача: дать серверу возможность выполнять FULLTEXT-поиск по заголовкам и тегам, не
// раскрывая ему открытый текст. Обычное шифрование для этого не годится: AES-GCM со
// случайным IV даёт разный результат при каждом вызове, и сравнить ничего нельзя.
//
// Решение: каждый символ слова заменяется на псевдослучайный, но ДЕТЕРМИНИРОВАННЫЙ код из
// таблицы, построенной по ключу пользователя. Одинаковые слова всегда кодируются одинаково,
// поэтому MySQL может их сопоставлять, но восстановить текст без ключа нельзя.
//
// Ограничения, вытекающие из схемы (см. также encodeWord):
//  * код символа зависит от его ПОЗИЦИИ в слове, поэтому поиск по середине слова невозможен —
//    только по началу; отсюда же необходимость expandTags();
//  * схема не является криптостойкой в строгом смысле: при большом объёме данных она
//    уязвима к частотному анализу. Это осознанный компромисс ради серверного поиска.
//    Тело заметки таким способом НЕ обрабатывается — только заголовок и теги.

// ---------- утилиты ----------
/**
 * SHA-256 от строки в hex. Дубль {@link sha256}, оставлен для читаемости криптоблока.
 * @param {string} str
 * @returns {Promise<string>} 64 hex-символа.
 */
async function sha256hex(str) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * HMAC-SHA256 над строкой.
 * @param {Uint8Array} keyBytes Ключ в виде байтов.
 * @param {string} msgStr Сообщение (UTF-8).
 * @returns {Promise<string>} Результат в hex (64 символа).
 */
async function hmacSha256Hex(keyBytes, msgStr) {
    const key = await crypto.subtle.importKey('raw', keyBytes, {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
    const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(msgStr));
    return Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Разбирает hex-строку в массив байтов. Валидность входа не проверяется.
 * @param {string} hex Строка чётной длины из шестнадцатеричных цифр.
 * @returns {Uint8Array}
 */
function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, (i * 2) + 2), 16);
    return out;
}

/**
 * Детерминированный генератор псевдослучайных чисел (mulberry32).
 *
 * Нужен именно ВОСПРОИЗВОДИМЫЙ генератор: кодовая таблица должна получаться абсолютно
 * одинаковой на любом устройстве и в любом браузере, иначе ранее сохранённый индекс
 * перестанет совпадать с новым и поиск сломается. Math.random() для этого непригоден.
 * Криптостойкость здесь не требуется и не подразумевается.
 *
 * @param {number} seed 32-битное зерно.
 * @returns {function(): number} Функция, возвращающая число в диапазоне [0, 1).
 */
function mulberry32(seed) {
    return function () {
        let t = seed += 0x6D2B79F5;
        t = Math.imul(t ^ t >>> 15, t | 1);
        t ^= t + Math.imul(t ^ t >>> 7, t | 61);
        return ((t ^ t >>> 14) >>> 0) / 4294967296;
    }
}

// ---------- генерация кодовой таблицы ----------
/*
Формируем массив кодов:
- 52 однобуквенных: a..z A..Z
- 52*52 двухбуквенных: все пары из a..z A..Z
Затем детерминированно перетасовываем, seed из (login + secret_key).
*/
/**
 * Строит кодовую таблицу пользователя — 2756 кодов (52 однобуквенных + 52*52 двухбуквенных),
 * детерминированно перетасованных на основе ключа.
 *
 * Коды состоят только из латинских букв: результат попадает в FULLTEXT-индекс MySQL,
 * а цифры, пунктуация и не-ASCII символы обрабатывались бы им непредсказуемо.
 * Двухбуквенные коды нужны, чтобы алфавита хватило на кириллицу и цифры.
 *
 * @param {string} secretKey Ключ, от которого зависит перестановка (в вызове — encryptionKey).
 * @returns {string[]} Массив из 2756 кодов.
 */
function buildCodebook(secretKey) {
    const letters = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
    const codes = [];

    // 1-символьные
    for (let i = 0; i < letters.length; i++) codes.push(letters[i]);

    // 2-символьные (всего 2704)
    for (let i = 0; i < letters.length; i++) {
        for (let j = 0; j < letters.length; j++) {
            codes.push(letters[i] + letters[j]);
        }
    }

    // тасуем детерминированно
    const seedStr = `${secretKey}:v1-codebook`;
    let seed = 0;
    for (let i = 0; i < seedStr.length; i++) seed = (seed + seedStr.charCodeAt(i)) >>> 0;
    const rand = mulberry32(seed);
    for (let i = codes.length - 1; i > 0; i--) {
        const j = Math.floor(rand() * (i + 1));
        [codes[i], codes[j]] = [codes[j], codes[i]];
    }
    return codes; // длина 52 + 2704 = 2756
}

// ---------- нормализация для FULLTEXT ----------
/*
Приводим к нижнему регистру — FULLTEXT по умолчанию case-insensitive.
*/
/**
 * Нормализация текста перед кодированием.
 * NFKC приводит визуально одинаковые символы к единой форме (иначе одно и то же слово,
 * набранное по-разному, дало бы разные коды), lowercase — потому что FULLTEXT в MySQL
 * регистронезависим, и различать регистр на этапе кодирования бессмысленно.
 * @param {string} s
 * @returns {string}
 */
function normalizeForFT(s) {
    s = s.normalize('NFKC');            // приведение форм Unicode
    s = s.toLowerCase();               // приводим к нижнему регистру
    return s;
}


// ---------- одностороннее кодирование ----------
/**
 * Создаёт состояние детерминированного кодировщика для конкретного ключа.
 *
 * Схема: idx = HMAC_SHA256(key2, символ) % CODES_LEN, плюс позиционный сдвиг
 * (позиция * step) для всех символов кроме первого, где
 * step = (HMAC_SHA256(key3, 'step') % CODES_LEN) | 1.
 * Нечётный шаг гарантирует, что сдвиг «пробегает» всё кольцо кодов и не зацикливается
 * на его части. Позиционный сдвиг нужен, чтобы повторяющиеся буквы внутри слова не давали
 * одинаковых кодов — иначе структура слова («мама», «тест») читалась бы прямо из индекса.
 *
 * key2 и key3 выводятся из общего корня разными солями, чтобы кодирование символов и
 * вычисление шага не зависели друг от друга.
 *
 * @param {string} secretKey Ключ пользователя (в вызове — encryptionKey из {@link genKeys}).
 * @returns {Promise<{encodeForIndex: function(string): Promise<string>, codesLen: number}>}
 */
async function makeEncState(secretKey) {
    const codes = buildCodebook(secretKey);
    const codesLen = codes.length;

    // derive двa ключа для HMAC (из sha256(secretKey))
    const rootHex = await sha256hex(`${secretKey}:v1`);
    // key2 и key3 просто разные «соль + корень»
    const key2 = hexToBytes(await sha256hex(rootHex + ':key2'));
    const key3 = hexToBytes(await sha256hex(rootHex + ':key3'));

    const stepHex = await hmacSha256Hex(key3, 'step');
    let step = (parseInt(stepHex.slice(0, 8), 16) % codesLen) | 1; // нечётный

    /**
     * Кодирует одно слово посимвольно.
     * Символ "_" сохраняется как есть и СБРАСЫВАЕТ позицию в 0. Благодаря этому части
     * составного тега («работа_проект») кодируются так же, как если бы они были отдельными
     * словами, — на этом построены expandTags() и автодополнение через LIKE на сервере.
     * @param {string} word
     * @returns {Promise<string>}
     */
    async function encodeWord(word) {
        if (!word) return '';
        let out = '';
        let pos = 0;

        for (const ch of word) {
            // Только "_" оставляем как есть и сбрасываем сдвиг.
            if (ch === '_') {
                out += '_';
                pos = 0;
                continue;
            }

            const h = await hmacSha256Hex(key2, ch);
            let idx = parseInt(h.slice(0, 8), 16) % codesLen;
            if (pos > 0) idx = (idx + pos * step) % codesLen;
            out += codes[idx];
            pos++;
        }

        return out;
    }


    /**
     * Кодирует произвольную строку (заголовок, набор тегов или поисковый запрос) в строку
     * для FULLTEXT-индекса.
     *
     * Правила разбора:
     *  - слова короче MIN_WORD_LENGTH отбрасываются: они всё равно отсекаются MySQL по
     *    innodb_ft_min_token_size и только раздували бы индекс;
     *  - "+" и "-" В НАЧАЛЕ слова сохраняются как есть — это операторы MySQL BOOLEAN MODE
     *    («обязательно есть» / «обязательно нет»), они должны дойти до сервера нетронутыми;
     *    те же символы внутри слова считаются его частью и кодируются;
     *  - всё, что не буква, не цифра и не "_", игнорируется.
     *
     * Одна и та же функция используется и при сохранении, и при поиске — иначе коды
     * не совпадут.
     *
     * @param {string} raw Исходный текст.
     * @returns {Promise<string>} Строка кодов, разделённых пробелами.
     */
    async function encodeForIndex(raw) {
        const norm = normalizeForFT(raw);  // уже NFKC + lowercased
        const MIN_WORD_LENGTH = 3;
        let result = '';
        let currentWord = '';
        let atWordStart = true; // определяем, в начале ли мы слова

        for (const ch of norm) {
            if (/\s/.test(ch)) {
                // завершение слова
                if (currentWord.length >= MIN_WORD_LENGTH) {
                    result += await encodeWord(currentWord);
                }
                currentWord = '';
                atWordStart = true;
                if (!result.endsWith(' ')) result += ' ';
            } else if (/[+\-]/.test(ch)) {
                if (atWordStart) {
                    // сохраняем плюс или минус как есть
                    result += ch;
                    atWordStart = true; // после него остаемся перед словом
                } else {
                    // плюс или минус внутри слова — включаем в кодируемую часть
                    currentWord += ch;
                }
            } else if (/[\p{L}\p{Nd}_]/u.test(ch)) {
                // начало или продолжение слова
                currentWord += ch;
                atWordStart = false;
            }
            // остальное — игнорируем
        }

        // обрабатываем хвост
        if (currentWord.length >= MIN_WORD_LENGTH) {
            result += await encodeWord(currentWord);
        }

        return result.trim();
    }


    return {encodeForIndex, codesLen};
}

/**
 * Выводит ключ AES-256-GCM из парольной фразы (PBKDF2-HMAC-SHA256, 100 000 итераций).
 *
 * Ключ создаётся неэкспортируемым (extractable = false), поэтому получить его байты из
 * JS невозможно даже при выполнении постороннего кода на странице.
 *
 * @param {string} passphrase Фраза или производный от неё материал.
 * @param {string} aesSalt Соль. В {@link genKeys} это детерминированное значение,
 *        выведенное из самой фразы: сервер в аутентификации не участвует и хранить
 *        случайную соль негде. Плата за это — отсутствие уникальной соли на пользователя,
 *        что компенсируется числом итераций и требованием к сложности фразы.
 * @returns {Promise<CryptoKey>}
 */
async function getAesKey(passphrase, aesSalt) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
        "raw",
        enc.encode(passphrase),
        {name: "PBKDF2"},
        false,
        ["deriveKey"]
    );
    const salt = enc.encode(aesSalt); // можно хранить глобально или с пользователем
    return await crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: salt,
            iterations: 100000,
            hash: "SHA-256"
        },
        keyMaterial,
        {name: "AES-GCM", length: 256},
        false,
        ["encrypt", "decrypt"]
    );
}

/**
 * PBKDF2(SHA-256) -> 32 байта -> hex. Базовый «корневой» материал, из которого
 * {@link genKeys} выводит login, secretKey, соль и ключ шифрования.
 *
 * Большое число итераций здесь — единственный барьер против оффлайн-перебора фразы,
 * поэтому уменьшать его нельзя: изменение параметра сделает НЕДОСТУПНЫМИ все ранее
 * сохранённые данные всех пользователей (сменится и ключ, и сам логин).
 *
 * @param {string} passphrase
 * @param {string} loginSalt Соль.
 * @param {number} [iterations=100000] Количество итераций.
 * @returns {Promise<string>} 64 hex-символа.
 */
async function deriveClientKeyHex(passphrase, loginSalt, iterations = 100000) {
    const enc = new TextEncoder();
    // 1) import raw passphrase as key material
    const keyMaterial = await crypto.subtle.importKey(
        'raw',
        enc.encode(passphrase),
        {name: 'PBKDF2'},
        false,
        ['deriveBits', 'deriveKey']
    );
    // 2) derive 256 bits
    const derivedBits = await crypto.subtle.deriveBits(
        {
            name: 'PBKDF2',
            hash: 'SHA-256',
            salt: enc.encode(loginSalt),   // salt = login (или login + какой-то fixed suffix)
            iterations: iterations
        },
        keyMaterial,
        256 // bits length
    );
    // 3) return hex (64 chars)
    return bytesToHex(derivedBits);
}


// --- Константы формата шифротекста ---
/** Размер блока открытого текста при шифровании. @type {number} */
const CHUNK_SIZE = 32 * 1024; // 32KB на чанк
/** Длина вектора инициализации AES-GCM (96 бит — рекомендованный размер). @type {number} */
const IV_SIZE = 12;

// --- Вспомогательные функции ---
/**
 * Кодирует массив байтов в Base64.
 * Преобразование идёт блоками по 32768 байт: String.fromCharCode.apply на длинном массиве
 * переполняет стек аргументов и падает на больших заметках.
 * @param {Uint8Array} u8
 * @returns {string}
 */
function uint8ToBase64(u8) {
    let binary = '';
    const CHUNK = 0x8000; // конвертация блоками
    for (let i = 0; i < u8.length; i += CHUNK) {
        binary += String.fromCharCode.apply(null, u8.subarray(i, i + CHUNK));
    }
    return btoa(binary);
}

/**
 * Декодирует Base64 в массив байтов.
 * @param {string} b64
 * @returns {Uint8Array}
 * @throws {DOMException} Если строка не является корректным Base64.
 */
function base64ToUint8(b64) {
    const binary = atob(b64);
    const len = binary.length;
    const u8 = new Uint8Array(len);
    for (let i = 0; i < len; i++) u8[i] = binary.charCodeAt(i);
    return u8;
}

/**
 * Шифрует текст ключом AES-256-GCM.
 *
 * Текст режется на блоки по {@link CHUNK_SIZE} байт, каждый блок шифруется СО СВОИМ
 * случайным IV. Повторное использование IV в GCM критически ослабляет шифр, поэтому
 * генерация IV на каждый блок обязательна.
 *
 * Формат результата (до Base64), блоки идут подряд:
 *   [4 байта длины шифротекста, big-endian][12 байт IV][шифротекст, включая тег GCM]
 *
 * @param {string} plaintext Открытый текст.
 * @param {CryptoKey} key Ключ AES-GCM.
 * @returns {Promise<string>} Шифротекст в Base64 — в таком виде он и хранится в БД.
 */
async function encryptText(plaintext, key) {
    const enc = new TextEncoder();
    const textBytes = enc.encode(plaintext);
    const chunks = [];

    // Разбиваем на части
    for (let offset = 0; offset < textBytes.length; offset += CHUNK_SIZE) {
        const part = textBytes.subarray(offset, offset + CHUNK_SIZE);
        const iv = crypto.getRandomValues(new Uint8Array(IV_SIZE));
        const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
            {name: "AES-GCM", iv},
            key,
            part
        ));

        // Формат: [4 байта длины блока][12 байт IV][шифротекст]
        const chunkLen = ciphertext.length;
        const block = new Uint8Array(4 + IV_SIZE + chunkLen);
        const dv = new DataView(block.buffer);
        dv.setUint32(0, chunkLen, false); // big-endian
        block.set(iv, 4);
        block.set(ciphertext, 4 + IV_SIZE);
        chunks.push(block);
    }

    // Собираем всё в один бинарный массив
    const totalLen = chunks.reduce((sum, b) => sum + b.length, 0);
    const result = new Uint8Array(totalLen);
    let pos = 0;
    for (const b of chunks) {
        result.set(b, pos);
        pos += b.length;
    }

    // Возвращаем Base64
    return uint8ToBase64(result);
}

/**
 * Расшифровывает строку, созданную {@link encryptText}.
 *
 * Функция НЕ бросает исключений: при повреждении данных или неподходящем ключе она
 * возвращает строку-маркер. Это позволяет массовым операциям (проверка бекапа, экспорт,
 * смена фразы) обработать все записи и показать сводку, а не прерваться на первой битой.
 *
 * ВНИМАНИЕ: строки '[Corrupted data]' и '[Corrupted data / invalid key]' сравниваются
 * ПО ЗНАЧЕНИЮ в нескольких местах кода (проверка бекапа, Text Tools, проверка фразы при
 * выборе файла). Менять их текст нельзя.
 *
 * @param {string} dataB64 Шифротекст в Base64.
 * @param {CryptoKey} key Ключ AES-GCM.
 * @returns {Promise<string>} Открытый текст либо строка-маркер ошибки.
 */
async function decryptText(dataB64, key) {
    let data;
    try {
        data = base64ToUint8(dataB64);
    } catch (err) {
        console.error("Decrypt error: base64ToUint8: " + err);
        return "[Corrupted data]";
    }
    // Потоковый режим обязателен: блоки режутся по 32 КБ БАЙТ, и многобайтовый символ UTF-8
    // (кириллица, эмодзи) может оказаться разрезан границей блока. Декодирование каждого блока
    // по отдельности давало бы на стыках символы U+FFFD.
    const dec = new TextDecoder();
    let pos = 0;
    let result = '';

    while (pos < data.length) {
        if (pos + 4 + IV_SIZE > data.length) {
            console.error('Corrupted data: incomplete header');
            return '[Corrupted data]'; // строку НЕ изменять!
        }

        const dv = new DataView(data.buffer, pos, 4);
        const chunkLen = dv.getUint32(0, false);
        pos += 4;

        const iv = data.subarray(pos, pos + IV_SIZE);
        pos += IV_SIZE;

        const ciphertext = data.subarray(pos, pos + chunkLen);
        pos += chunkLen;

        let decrypted = '';
        try {
            decrypted = await crypto.subtle.decrypt(
                {name: "AES-GCM", iv},
                key,
                ciphertext
            );
            result += dec.decode(decrypted, {stream: true});
        } catch (err) {
            console.error("Decrypt error: Corrupted data / invalid key");
            result += dec.decode(); // сбросить незавершённый символ предыдущего блока, если был
            decrypted = "[Corrupted data / invalid key]"; // строку НЕ изменять!
            result += decrypted;
        }

    }

    result += dec.decode(); // завершение потока
    return result;
}

// === Создание подписи запроса ===
/**
 * Рассчитывает подпись API-запроса.
 *
 * Формат строки для хеширования:
 *   login:timestamp:operation:secretKey[:id=..][:query=..][:title=..][:rtitle=..][:tags=..][:rtags=..][:text=..]
 *
 * Сессий и cookie в приложении нет — подпись одновременно и аутентифицирует пользователя
 * (secretKey знают только клиент и сервер), и защищает параметры от подмены, а связка с
 * timestamp защищает от повторной отправки перехваченного запроса.
 *
 * КРИТИЧНО: точно такая же строка собирается в api.php (см. блок сборки $sign_string).
 * Набор полей, их порядок и условие «включать только непустые» должны совпадать
 * с точностью до символа, иначе сервер ответит bad_signature.
 * Поля content / backup_sign / passwd / user_secret_key подписью НЕ покрыты.
 * Поля fido_id / fido_blob / fido_cred / fido_name (операции с аппаратными ключами) — покрыты.
 *
 * @param {string} operation Имя операции API.
 * @param {number} timestamp Unix-время в секундах.
 * @param {Object|null} data Параметры запроса.
 * @param {string} [myLogin] Логин; если не задан — берётся глобальный {@link login}.
 * @param {string} [mySecretKey] Ключ; если не задан — берётся глобальный {@link secretKey}.
 *        Явная передача нужна операциям, работающим от имени ДРУГОГО аккаунта
 *        (регистрация и перенос данных при смене парольной фразы).
 * @returns {Promise<string>} Подпись sha256 в hex.
 */
async function makeSignature(operation, timestamp, data, myLogin = '', mySecretKey = '') {
    let extra = '';

    if (!myLogin) myLogin = login;
    if (!mySecretKey) mySecretKey = secretKey;

    // Добавим в подпись параметры id и query, если они присутствуют в запросе
    if (data && typeof data === 'object') {
        const parts = [];
        if (data.id) parts.push('id=' + data.id);
        if (data.query) parts.push('query=' + data.query);
        if (data.title) parts.push('title=' + data.title);
        if (data.rtitle) parts.push('rtitle=' + data.rtitle);
        if (data.tags) parts.push('tags=' + data.tags);
        if (data.rtags) parts.push('rtags=' + data.rtags);
        if (data.text) parts.push('text=' + data.text);
        if (data.fido_id) parts.push('fido_id=' + data.fido_id);
        if (data.fido_blob) parts.push('fido_blob=' + data.fido_blob);
        if (data.fido_cred) parts.push('fido_cred=' + data.fido_cred);
        if (data.fido_name) parts.push('fido_name=' + data.fido_name);
        if (parts.length) extra = ':' + parts.join(':');
    }

    let base = `${myLogin}:${timestamp}:${operation}:${mySecretKey}${extra}`;
    //let mySign = await sha256(base);
    //if (debugIsOn === true) document.getElementById('debug').textContent += "\nmakeSignature => " + base + " " + mySign + "\n";
    return sha256(base);
}

// === AJAX ===
/**
 * Единственная точка обращения к серверу: собирает payload, подписывает его и отправляет POST.
 *
 * Никогда не бросает исключений — сетевые ошибки и неверный JSON превращаются в объект
 * вида {ok: false, error, msg}, чтобы вызывающий код обрабатывал их так же, как ошибки API.
 *
 * @param {string} operation Имя операции API (login, search, add, modify, get, delete,
 *        gettags, export, backup, restore, signup, terminate, fido_add, fido_list, fido_del,
 *        а также анонимная fido_fetch — для неё login и подпись сервером не проверяются).
 * @param {Object|null} data Дополнительные параметры операции.
 * @param {string} apiUrl Полный URL api.php выбранного сервера.
 * @param {string} login Логин, от имени которого выполняется запрос.
 * @param {string} [mySecretKey] Ключ подписи; по умолчанию — глобальный secretKey.
 * @returns {Promise<Object>} Разобранный ответ сервера либо объект с ok:false.
 */
async function sendRequest(operation, data, apiUrl, login, mySecretKey = '') {
    if (debugIsOn) console.log(`sendRequest('${operation}',...)`);
    const timestamp = Math.floor(Date.now() / 1000);
    const sign = await makeSignature(operation, timestamp, data, login, mySecretKey);
    const payload = {login, timestamp, operation, sign, ...(data || {})};
    const body = JSON.stringify(payload); // сериализуем один раз: и для проверки размера, и для отправки

    // Предварительная проверка размера на клиенте: сервер отвергнет слишком большой запрос
    // с кодом 413, но при плохом канале пользователь успеет впустую отправить мегабайты.
    const byteLength = new TextEncoder().encode(body).length;
    if (byteLength > serverMaxInput) {
        const sizeMB = (byteLength / (1024 * 1024)).toFixed(2);
        const msg = `Размер данных для отправки на сервер слишком большой (~${sizeMB} МБ)\n\n` +
            `Сервер принимает не более ${serverMaxInput / (1024*1024)} МБ.`;
        return { ok: false, error: "payload_too_large_locally", msg: msg };
    }

    if (debugIsOn === true) document.getElementById('debug').textContent += "\nЗапрос => " + JSON.stringify(payload, null, 2) + "\n";

    // Таймаут: иначе запрос к «зависшему» серверу ждал бы ответа бесконечно
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    let text;
    try {
        const res = await fetch(apiUrl, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body,
            signal: controller.signal,
        });
        text = await res.text();
    } catch (e) {
        const timedOut = e && e.name === 'AbortError';
        return {
            ok: false,
            error: "request_failed",
            msg: timedOut ? `Request to server ${apiUrl} timed out (${REQUEST_TIMEOUT_MS / 1000} s)` : `Request to server ${apiUrl} failed `
        };
    } finally {
        clearTimeout(timer);
    }
    if (debugIsOn === true) document.getElementById('debug').textContent += "\nОтвет <= " + text + "\n";
    try {
        return JSON.parse(text);
    } catch (e) {
        console.warn('Invalid JSON response:', text.slice(0, 300) + '...');
        return {ok: false, error: "invalid_json", msg: "Invalid server response"};
    }
}

/**
 * Преобразует BBCode-подобную разметку заметки в HTML для отображения.
 *
 * Тело заметки хранится и редактируется именно в этой разметке — HTML в БД не попадает.
 * Результат вставляется через innerHTML, поэтому порядок операций критичен: СНАЧАЛА
 * экранируются &, < и >, и только потом генерируются собственные теги. Любая новая замена
 * должна добавляться после экранирования, иначе появится XSS.
 *
 * Кавычки экранируются вместе с &, <, >, поэтому значение внутри [url=...] не может
 * «вырваться» из атрибута href. Схемы javascript:/data:/vbscript: в ссылках заменяются на "#"
 * ({@link safeHref}). Дополнительно всё это страхует строгая CSP в index.html
 * (script-src 'self', без 'unsafe-inline'). Якоря [id=...] получают префикс "anchor-",
 * чтобы текст заметки не мог подменить id служебных элементов страницы.
 *
 * Поддерживаются: [b] [i] [u] [s] [small] [h3] [h4] [hr] [ol] [ul] [li] [code] [quote]
 * [center] [justify] [url=...] [link=...] [id=...], а также автолинковка http/https.
 * Особые случаи ссылок:
 *   [url=#123]  — переход к другой заметке (класс internal-link, см. handleInternalClick);
 *   [url=#имя]  — якорь внутри текущей заметки;
 *   ссылки на известные облачные хранилища получают класс с иконкой.
 *
 * @param {string} input Текст заметки в разметке.
 * @returns {string} HTML.
 */
function bbcodeToHtml(input) {
    if (!input) return "";

    // 0. Экранируем HTML для защиты от XSS (кавычки — чтобы нельзя было выйти за пределы атрибута)
    let text = input
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");

    // 1. Переводы строк → <br>\n
    text = text.replace(/\r?\n/g, "<br>\n");

    // 2. Преобразуем http/https в ссылки, кроме тех, что внутри [url=...]
    text = text.replace(
        /(?<!\[url=)(?<!\[link=)(?<!src=['"]*)(https?:\/\/[^\s<>\]\[]*?)([.,)]?)(?=$|\s|<|>|,|\)|])/gi,
        (match, url, punct) => {
            // Если последним символом URL является точка или запятая — выносим её за ссылку
            const lastChar = url.slice(-1);
            if (/[.,]/.test(lastChar)) {
                url = url.slice(0, -1);
                return `<a href="${url}" target="_blank" rel="noopener noreferrer">${url}</a>${lastChar}${punct}`;
            } else {
                return `<a href="${url}" target="_blank" rel="noopener noreferrer">${url}</a>${punct}`;
            }
        }
    );

    // 3. Замены PHPBB тегов
    // noinspection HtmlUnknownTarget,HtmlUnknownAnchorTarget
    const replacements = [
        {re: /\[h3](.*?)\[\/h3]/gis, to: "<h3>$1</h3>"},
        {re: /\[h4](.*?)\[\/h4]/gis, to: "<h4>$1</h4>"},
        {re: /\[b](.*?)\[\/b]/gis, to: "<b>$1</b>"},
        {re: /\[i](.*?)\[\/i]/gis, to: "<i>$1</i>"},
        {re: /\[u](.*?)\[\/u]/gis, to: "<u>$1</u>"},
        {re: /\[s](.*?)\[\/s]/gis, to: "<s>$1</s>"},
        {re: /\[small](.*?)\[\/small]/gis, to: "<small>$1</small>"},
        {re: /\[hr]/gi, to: "<hr>"},
        {re: /\[ol](.*?)\[\/ol]/gis, to: "<ol>$1</ol>"},
        {re: /\[ul](.*?)\[\/ul]/gis, to: "<ul>$1</ul>"},
        {re: /\[li](.*?)\[\/li]/gis, to: "<li>$1</li>"},
        {re: /\[code](.*?)\[\/code]/gis, to: "<code>$1</code>"},
        {re: /\[quote](.*?)\[\/quote]/gis, to: "<pre>$1</pre>"},
        {re: /\[justify](.*?)\[\/justify]/gis, to: "<div class='align-justify'>$1</div>"},
        {re: /\[center](.*?)\[\/center]/gis, to: "<div class='align-center'>$1</div>"},
       // {
       //     re: /\[iframe]([^\]]+)\[\/iframe]/gis,
       //     to: '<iframe $1></iframe>'
       // },
        {
            re: /\[id=([^\]]+)]/gis,
            to: '<span id="anchor-$1" class="link-id"></span>'
        },
        {
            // Внутренние ссылки на другие статьи
            re: /\[url=#([0-9]+)](.*?)\[\/url]/gis,
            to: '<a href="#$1" data-id="$1" class="internal-link">$2</a>'
        },
        {
            // Внутренние ссылки внутри одного документа
            re: /\[url=#([0-9a-z_-]+)](.*?)\[\/url]/gis,
            to: '<a href="#anchor-$1" class="internal-href">$2</a>'
        },
        {
            // Ссылки на загрузку файлов
            re: /\[url=https:\/\/(www\.dropbox\.com|1drv\.ms|drive\.google\.com|cloud\.mail\.ru)([^\]#]+)](.*?)\[\/url]/gis,
            to: '<a href="https://$1$2" class="link-with-icon" target="_blank" rel="noopener noreferrer">$3</a>'
        },
        {
            re: /\[url=([^\]]+)](.*?)\[\/url]/gis,
            to: (m, href, label) => `<a href="${safeHref(href)}" target="_blank" rel="noopener noreferrer">${label}</a>`
        },
        {
            re: /\[link=([^\]]+)](.*?)\[\/link]/gis,
            to: (m, href, label) => `<a href="${safeHref(href)}" target="_blank" rel="noopener noreferrer">${label}</a>`
        },

    ];

    for (const {re, to} of replacements) {
        text = text.replace(re, to);
    }

    return text;
}

/**
 * Отсекает ссылки с исполняемыми схемами (javascript:, data:, vbscript:) — такие заменяются
 * на "#". Остальные значения возвращаются как есть: относительные пути, http(s), mailto и т.п.
 * Пробелы и управляющие символы перед проверкой убираются, иначе "java\tscript:" прошёл бы.
 * @param {string} href Значение из [url=...] (уже HTML-экранированное).
 * @returns {string}
 */
function safeHref(href) {
    const probe = String(href).replace(/[\s\u0000-\u001f]+/g, '').toLowerCase();
    return /^(javascript|data|vbscript):/.test(probe) ? '#' : href;
}

// === Универсальный autocomplete для тегов по ID ===
/**
 * Подключает к текстовому полю автодополнение по уже существующим тегам пользователя.
 *
 * Как это работает при полном шифровании: клиент кодирует введённый фрагмент тем же
 * детерминированным кодом, что и сохранённые теги, сервер выполняет LIKE '%код%' по
 * поисковому полю и возвращает ЗАШИФРОВАННЫЕ наборы тегов подходящих заметок; клиент
 * расшифровывает их и уже локально отбирает подходящие теги. Сервер при этом не узнаёт
 * ни фрагмента, ни результата.
 *
 * Из-за позиционного сдвига в кодировщике совпадение возможно только по НАЧАЛУ слова.
 * Составные теги ищутся по частям благодаря {@link expandTags}.
 *
 * Выпадающий список добавляется в document.body и позиционируется вручную: внутри формы
 * его обрезал бы overflow родительских контейнеров.
 *
 * @param {string} inputId id элемента <input>/<textarea>, к которому подключается подсказка.
 * @returns {void}
 */
function initTagAutocomplete(inputId) {
    const inputElem = document.getElementById(inputId);
    if (!inputElem) {
        console.warn(`initTagAutocomplete: элемент с ID "${inputId}" не найден`);
        return;
    }

    let suggestionBox = document.createElement('div');
    suggestionBox.className = 'autocomplete-box';
    suggestionBox.id = 'autocomplete-' + inputId;
    document.body.appendChild(suggestionBox);

    let activeIndex = -1; // индекс текущего выделенного элемента
    let currentSuggestions = [];
    let inputSeq = 0; // номер последнего ввода: ответ на более ранний ввод отбрасывается

    /**
     * Совмещает выпадающий список с полем ввода. Вызывается перед каждым показом и на resize,
     * так как блок лежит в body и сам за полем не следует.
     * @returns {void}
     */
    function positionBox() {
        const rect = inputElem.getBoundingClientRect();
        suggestionBox.style.left = rect.left + window.scrollX + 'px';
        suggestionBox.style.top = rect.bottom + window.scrollY + 'px';
        suggestionBox.style.width = rect.width + 'px';
    }

    // --- Кеш для autocomplete ---
    // Каждый запрос подсказок — это сетевой вызов плюс расшифровка десятков записей,
    // поэтому результаты кешируются на короткое время. Короткий TTL нужен, чтобы только
    // что созданные теги появлялись в подсказках почти сразу.
    // Map сохраняет порядок вставки, что позволяет реализовать вытеснение по LRU.
    const TAG_CACHE = new Map(); // key -> {time, data}
    const TAG_CACHE_TTL = 10_000; // 10 секунд
    const TAG_CACHE_MAX = 100;

    /**
     * Читает подсказки из кеша с проверкой TTL; при попадании переносит запись
     * в конец Map (обновление позиции для LRU).
     * @param {string} key Фрагмент тега.
     * @returns {string[]|null} null — промах или устаревшая запись.
     */
    function tagCacheGet(key) {
        const item = TAG_CACHE.get(key);
        if (!item) return null;

        // проверка TTL
        if (Date.now() - item.time > TAG_CACHE_TTL) {
            TAG_CACHE.delete(key);
            return null;
        }

        // LRU — перенос в конец
        TAG_CACHE.delete(key);
        TAG_CACHE.set(key, item);

        return item.data;
    }

    /**
     * Кладёт подсказки в кеш, вытесняя самую старую запись при переполнении.
     * @param {string} key Фрагмент тега.
     * @param {string[]} data Найденные теги.
     * @returns {void}
     */
    function tagCacheSet(key, data) {
        TAG_CACHE.set(key, {time: Date.now(), data});

        // ограничиваем размер
        if (TAG_CACHE.size > TAG_CACHE_MAX) {
            // удаляем самый старый ключ (первый в Map)
            const firstKey = TAG_CACHE.keys().next().value;
            TAG_CACHE.delete(firstKey);
        }
    }

    /**
     * Получает и расшифровывает список тегов, подходящих под фрагмент.
     * Ограничения длины совпадают с проверками схемы операции `gettags` на сервере:
     * слишком короткий фрагмент дал бы почти всю базу, слишком длинный будет отвергнут.
     * @param {string} fragment Последнее слово, которое набирает пользователь.
     * @returns {Promise<string[]>} Уникальные теги в исходном написании.
     */
    async function fetchTags(fragment) {
        if (!fragment || fragment.length < 3 || fragment.length > 15) return [];

        const cached = tagCacheGet(fragment);
        if (cached) return cached;

        try {
            const encQuery = await ENC.encodeForIndex(fragment);
            const res = await sendRequest('gettags', {query: encQuery}, apiUrl, login, secretKey);

            const encryptedTagsList = (res && Array.isArray(res.tags)) ? res.tags : [];

            const lowerFragment = fragment.trim().toLowerCase();
            const matchedTags = new Map();

            for (const encTag of encryptedTagsList) {
                try {
                    const decrypted = await decryptText(encTag, aesKey);
                    const tags = decrypted.split(/[, ]+/).map(t => t.trim()).filter(Boolean);

                    for (const tag of tags) {
                        const tagLower = tag.toLowerCase();
                        if (tagLower.includes(lowerFragment) && !matchedTags.has(tagLower)) {
                            matchedTags.set(tagLower, tag);
                        }
                    }
                } catch {
                }
            }

            const result = Array.from(matchedTags.values());

            tagCacheSet(fragment, result);

            return result;

        } catch (e) {
            console.error('Ошибка autocomplete:', e);
            return [];
        }
    }


    /**
     * Обработчик ввода: подсказки ищутся только для последнего слова в поле
     * (теги разделяются запятой или пробелом).
     * @returns {Promise<void>}
     */
    async function onInput() {
        const value = inputElem.value;
        const parts = value.split(/[ ,]/).map(s => s.trim());
        const last = parts[parts.length - 1] || '';
        const seq = ++inputSeq;
        if (last.length < 3) {
            suggestionBox.style.display = 'none';
            return;
        }
        const suggestions = await fetchTags(last);
        if (seq !== inputSeq) return; // пока ждали ответ, пользователь продолжил ввод
        currentSuggestions = suggestions;
        activeIndex = -1;
        renderSuggestions(suggestions);
    }

    /**
     * Отрисовывает список подсказок.
     * Используется mousedown, а не click: click срабатывает уже после blur поля ввода,
     * к этому моменту список успевает скрыться и выбор не проходит.
     * @param {string[]} list
     * @returns {void}
     */
    function renderSuggestions(list) {
        suggestionBox.innerHTML = '';
        if (!list.length) {
            suggestionBox.style.display = 'none';
            return;
        }

        list.forEach((tag, index) => {
            const item = document.createElement('div');
            item.className = 'autocomplete-item';
            item.textContent = tag;
            item.addEventListener('mousedown', e => {
                e.preventDefault();
                selectTag(tag);
            });
            if (index === activeIndex) item.classList.add('active');
            suggestionBox.appendChild(item);
        });

        positionBox();
        suggestionBox.style.display = 'block';
    }

    /**
     * Подставляет выбранный тег вместо последнего набираемого слова и добавляет
     * разделитель, чтобы можно было сразу вводить следующий тег.
     * @param {string} tag
     * @returns {void}
     */
    function selectTag(tag) {
        const parts = inputElem.value.split(/[ ,]/).map(s => s.trim());
        parts[parts.length - 1] = tag;
        inputElem.value = parts.filter(Boolean).join(', ') + ', ';
        suggestionBox.style.display = 'none';
        inputElem.focus();
    }

    // === управление клавиатурой ===
    /**
     * Клавиатурная навигация по подсказкам: стрелки, Enter — выбрать, Escape — закрыть.
     * Обработчик молча выходит, если список скрыт, чтобы не перехватывать Enter
     * при обычной отправке формы.
     * @param {KeyboardEvent} e
     * @returns {void}
     */
    function onKeyDown(e) {
        const items = suggestionBox.querySelectorAll('.autocomplete-item');
        if (!items.length || suggestionBox.style.display === 'none') return;

        switch (e.key) {
            case 'ArrowDown':
                e.preventDefault();
                activeIndex = (activeIndex + 1) % items.length;
                updateActiveItem(items);
                scrollToActive(inputId);
                break;
            case 'ArrowUp':
                e.preventDefault();
                activeIndex = (activeIndex - 1 + items.length) % items.length;
                updateActiveItem(items);
                scrollToActive(inputId);
                break;
            case 'Enter':
                if (activeIndex >= 0 && activeIndex < currentSuggestions.length) {
                    e.preventDefault();
                    selectTag(currentSuggestions[activeIndex]);
                }
                break;
            case 'Escape':
                suggestionBox.style.display = 'none';
                activeIndex = -1;
                break;
        }
    }

    /**
     * Переносит подсветку на текущий выбранный элемент списка.
     * @param {NodeListOf<Element>} items
     * @returns {void}
     */
    function updateActiveItem(items) {
        items.forEach((item, i) => {
            item.classList.toggle('active', i === activeIndex);
        });
    }

    inputElem.addEventListener('input', onInput);
    inputElem.addEventListener('keydown', onKeyDown);
    inputElem.addEventListener('blur', () => setTimeout(() => suggestionBox.style.display = 'none', 150));
    window.addEventListener('resize', positionBox);

    // Убираем подсказки при отправке формы
    inputElem.form?.addEventListener('submit', () => {
        suggestionBox.style.display = 'none';
        suggestionBox.innerHTML = '';
    });
}

/**
 * Прокручивает выпадающий список подсказок так, чтобы выбранный стрелками элемент
 * оставался в видимой части. Блок ищется по id вида `autocomplete-<inputId>` —
 * такой же формируется в {@link initTagAutocomplete}, поэтому на странице может
 * одновременно работать несколько независимых автодополнений.
 * @param {string} inputId id поля ввода, к которому относится список.
 * @returns {void}
 */
function scrollToActive(inputId) {

    const boxId = `autocomplete-${inputId}`; // Уникальный ID, как в initTagAutocomplete
    const box = document.getElementById(boxId);

    if (!box) {
        return;
    }

    const activeLi = box.querySelector('div.active');

    if (!activeLi) {
        return;
    }

    // Расчёт позиции (относительно box)
    const boxRect = box.getBoundingClientRect();
    const liRect = activeLi.getBoundingClientRect();
    const scrollTop = box.scrollTop;
    const boxHeight = box.clientHeight;
    const liTopRelative = liRect.top - boxRect.top + scrollTop; // Относительная позиция li
    const liHeight = liRect.height;

    // Прокрутка: если li вне viewport box — центрируем
    if (liTopRelative < scrollTop) {
        // Слишком высоко
        box.scrollTop = liTopRelative - (boxHeight / 3); // 1/3 сверху для плавности
    } else if (liTopRelative + liHeight > scrollTop + boxHeight) {
        // Слишком низко
        box.scrollTop = liTopRelative + liHeight - (boxHeight * 2 / 3); // 2/3 снизу
    }
}

/**
 * Превращает строку тегов в набор <span> для отображения под заметкой.
 * Результат вставляется через innerHTML, поэтому потенциально опасные символы
 * вырезаются, а не экранируются — в тегах они всё равно не нужны.
 * По готовым элементам работает делегированный обработчик, запускающий поиск по тегу.
 * @param {string} tagsString Расшифрованные теги через запятую или пробел.
 * @param {string} [myClass='tag-label'] CSS-класс для каждого тега.
 * @returns {string} HTML.
 */
function formatTags(tagsString, myClass = 'tag-label') {
    if (!tagsString) return "";

    // Удаляем потенциально опасные символы
    const safeString = tagsString.replace(/[<>"']/g, "");

    // Разделяем по запятым или пробелам
    const tags = safeString
        .split(/[\s,]+/)
        .map(t => t.trim())
        .filter(t => t.length > 0);

    // Формируем HTML
    return tags.map(tag => `<span class="${myClass}">${tag}</span>`).join("");
}

/**
 * Форматирует дату/время из MySQL по маске в стиле PHP-функции date().
 * Пробел в строке заменяется на "T", иначе Safari отказывается разбирать такую дату.
 * Поддерживаемые символы маски: Y y m d H i s.
 * @param {string} strDateTime Строка вида "2025-01-31 14:05:00".
 * @param {string} format Маска, например 'd.m.y H:i'.
 * @returns {string} Пустая строка, если дата не задана.
 */
function formatDate(strDateTime, format) {
    if (!strDateTime) return '';
    const date = new Date(strDateTime.replace(" ", "T"));
    const pad = (n) => (n < 10 ? '0' + n : n);

    const map = {
        Y: date.getFullYear(),
        y: date.getFullYear().toString().slice(2),
        m: pad(date.getMonth() + 1),
        d: pad(date.getDate()),
        H: pad(date.getHours()),
        i: pad(date.getMinutes()),
        s: pad(date.getSeconds()),
    };

    return format.replace(/[YymdHis]/g, (m) => map[m]);
}

/**
 * Включает обработку ссылок на другие заметки в только что отрисованном тексте.
 * Вызывается после каждой отрисовки, поэтому старый обработчик предварительно снимается —
 * иначе на одном элементе накопятся дубли и заметка откроется несколько раз.
 * @returns {void}
 */
function initInternalLinks() {
    // Находим все ссылки с классом internal-link
    const links = document.querySelectorAll('a.internal-link');
    links.forEach(link => {
        // Сначала снимаем возможный старый обработчик (на случай повторной инициализации)
        link.removeEventListener('click', handleInternalClick);
        link.addEventListener('click', handleInternalClick);
    });
}

/**
 * Переход по внутренней ссылке [url=#123]: открывает заметку, не покидая страницу.
 * С Ctrl (Cmd на Mac) — в новой вкладке, как обычные ссылки.
 * @this {HTMLAnchorElement}
 * @param {MouseEvent} e
 * @returns {Promise<void>}
 */
async function handleInternalClick(e) {
    e.preventDefault();
    const id = parseInt(this.dataset.id, 10);
    if (isNaN(id)) return;
    if (e.ctrlKey || e.metaKey) {
        openNoteInNewTab(id);
    } else {
        await viewNote(id);
    }
}

// === Открытие заметки в новой вкладке без повторного ввода фразы ===
//
// Ключи живут только в памяти вкладки, поэтому новая вкладка просит фразу у открывшей:
//   1) openNoteInNewTab() открывает страницу с меткой #handoff и запоминает окно;
//   2) новая вкладка (requestHandoff) шлёт открывшей 'smemo:ready';
//   3) handoffRequestHandler() отвечает фразой — один раз и только окну, которое открыл сам;
//   4) loginByHandoff() выполняет обычный вход и показывает заметку.
// Фраза передаётся через postMessage в пределах своего origin: в хранилища, URL
// и на сервер она не попадает. id заметки в URL тоже не пишется.

/**
 * Открывает заметку в новой вкладке. Вызывать только из обработчика действия
 * пользователя, иначе браузер заблокирует вкладку.
 * @param {number} id
 * @returns {void}
 */
function openNoteInNewTab(id) {
    // noopener ставить нельзя: новой вкладке нужен window.opener, чтобы запросить фразу
    const tab = window.open(location.pathname + location.search + '#handoff', '_blank');
    if (!tab) {
        alert('Браузер не дал открыть новую вкладку. Разрешите всплывающие окна для этого сайта.');
        return;
    }
    pendingTabs.set(tab, id);
}

/**
 * Отвечает фразой на запрос вкладки, открытой через {@link openNoteInNewTab}.
 * @param {MessageEvent} e
 * @returns {void}
 */
function handoffRequestHandler(e) {
    if (e.origin !== location.origin || e.data !== 'smemo:ready' || !pendingTabs.has(e.source)) return;
    const id = pendingTabs.get(e.source);
    pendingTabs.delete(e.source); // второй раз (например, после F5 в той вкладке) не отвечаем
    if (!isLoggedIn) return;
    e.source.postMessage({
        type: 'smemo:handoff',
        id,
        login,
        apiUrl,
        passphrase: document.getElementById('passphrase').value
    }, location.origin);
}

/**
 * Запрашивает фразу у вкладки, открывшей эту.
 * @returns {Promise<{id: number, login: string, apiUrl: string, passphrase: string}|null>}
 *          null — открывшей вкладки нет или она не ответила за 5 секунд.
 */
function requestHandoff() {
    const parent = window.opener;
    if (!parent) return Promise.resolve(null);
    return new Promise((resolve) => {
        const finish = (data) => {
            clearTimeout(timer);
            window.removeEventListener('message', onMessage);
            window.opener = null; // связь между вкладками больше не нужна
            resolve(data);
        };
        const onMessage = (e) => {
            if (e.origin === location.origin && e.source === parent && e.data && e.data.type === 'smemo:handoff') {
                finish(e.data);
            }
        };
        const timer = setTimeout(() => finish(null), 5000);
        window.addEventListener('message', onMessage);
        parent.postMessage('smemo:ready', location.origin);
    });
}

/**
 * Вход в новой вкладке с фразой из открывшей её вкладки и показ нужной заметки.
 * @returns {Promise<boolean>} false — фразу получить не удалось, нужен обычный вход.
 */
async function loginByHandoff() {
    // Метку убираем сразу: после F5 вкладка должна вести себя как обычная
    history.replaceState(history.state, '', location.pathname + location.search);
    const data = await requestHandoff();
    // Поле фразы в открывшей вкладке могли изменить уже после входа. Тогда фраза не
    // соответствует аккаунту, и doLogin() предложил бы зарегистрировать новый.
    if (!data || (await genKeys(data.passphrase))[0] !== data.login) return false;

    selectApiServer.value = data.apiUrl; // в другой вкладке могли выбрать другой сервер
    // sessionStorage — копия из открывшей вкладки, в ней её заметка. Подставляем свою:
    // doLogin() откроет её так же, как после перезагрузки страницы.
    sessionStorageSet('lastSwitch', 'viewArea');
    sessionStorageSet('lastViewID', data.id);
    sessionStorageRemove('lastEditID');

    const field = document.getElementById('passphrase');
    field.value = data.passphrase;
    field.dispatchEvent(new Event('input', {bubbles: true})); // иконки и оценка сложности
    await doLogin(data.passphrase, true, {skipScoreCheck: true});
    return true;
}

/**
 * Меню по правому клику и открытие средней кнопкой для ссылок на заметки: внутренних ссылок
 * в тексте и результатов поиска. Обработчики висят на контейнерах, содержимое которых
 * перерисовывается, поэтому вызывается один раз при загрузке.
 * @returns {void}
 */
function initNoteLinkMenu() {
    const noteId = (e) => {
        const link = e.target.closest('a.internal-link, a.action-link[data-id]');
        return link ? parseInt(link.dataset.id, 10) : NaN;
    };
    for (const containerId of ['viewContent', 'searchResultsList']) {
        const container = document.getElementById(containerId);
        container.addEventListener('contextmenu', (e) => {
            const id = noteId(e);
            if (isNaN(id)) return; // на остальном тексте — обычное меню браузера
            e.preventDefault();
            showNoteLinkMenu(id, e.clientX, e.clientY);
        });
        container.addEventListener('auxclick', (e) => {
            const id = noteId(e);
            if (e.button !== 1 || isNaN(id)) return;
            e.preventDefault();
            openNoteInNewTab(id);
        });
    }
    document.addEventListener('pointerdown', (e) => {
        if (!e.target.closest('#noteLinkMenu')) closeNoteLinkMenu();
    });
    window.addEventListener('scroll', closeNoteLinkMenu, {passive: true});
    window.addEventListener('resize', closeNoteLinkMenu);
    window.addEventListener('blur', closeNoteLinkMenu);
}

/**
 * Показывает меню внутренней ссылки у курсора, не давая ему выйти за край экрана.
 * @param {number} id id заметки, на которую ведёт ссылка.
 * @param {number} x
 * @param {number} y
 * @returns {void}
 */
function showNoteLinkMenu(id, x, y) {
    closeNoteLinkMenu();
    const menu = document.createElement('div');
    menu.id = 'noteLinkMenu';
    menu.setAttribute('role', 'menu');
    const item = document.createElement('button');
    item.type = 'button';
    item.setAttribute('role', 'menuitem');
    item.textContent = 'Открыть в новой вкладке';
    item.addEventListener('click', () => {
        closeNoteLinkMenu();
        openNoteInNewTab(id);
    });
    menu.append(item);
    document.body.append(menu);
    menu.style.left = Math.max(0, Math.min(x, document.documentElement.clientWidth - menu.offsetWidth)) + 'px';
    menu.style.top = Math.max(0, Math.min(y, window.innerHeight - menu.offsetHeight)) + 'px';
    item.focus({preventScroll: true});
}

/**
 * Закрывает меню внутренней ссылки.
 * @returns {boolean} true — меню было открыто.
 */
function closeNoteLinkMenu() {
    const menu = document.getElementById('noteLinkMenu');
    if (!menu) return false;
    menu.remove();
    return true;
}

// WYSIWYG editor
/**
 * Превращает обычную <textarea> в визуальный редактор.
 *
 * Устройство: textarea НЕ удаляется, а прячется рядом с contentEditable-областью внутри
 * общей обёртки и продолжает служить хранилищем значения. Благодаря этому продолжают
 * работать form.reset(), обычная отправка формы и режим «исходного кода» — кнопка ⌘
 * просто показывает textarea вместо визуальной области.
 *
 * Формат хранения — BBCode-подобная разметка; преобразование в обе стороны выполняют
 * внутренние bbToHtml() и htmlToBb(). Синхронизация «визуальная область -> textarea»
 * навешивается на submit формы с {capture: true}, чтобы отработать раньше обработчика
 * отправки. Этот обработчик обязательно снимается в {@link destroyWysiwyg}, иначе при
 * повторной инициализации накопятся дубли и текст будет обработан несколько раз.
 *
 * @param {string} id id элемента <textarea>.
 * @returns {void}
 */
function makeWysiwyg(id) {
    //alert('debug: makeWysiwyg '+id);
    const textarea = document.getElementById(id);
    if (!textarea) return;
    if (textarea.dataset.wysiwygInit === "1") destroyWysiwyg(id);
    textarea.dataset.wysiwygInit = "1";

    const wrapper = document.createElement('div');
    wrapper.className = 'wysiwyg-wrapper';

    const toolbar = document.createElement('div');
    toolbar.className = 'wysiwyg-toolbar';
    const buttons = [
        {label: '<b>B</b>', tag: 'b'},
        {label: '<em>i</em>', tag: 'i'},
        {label: '<u>U</u>', tag: 'u'},
        {label: '<s>S</s>', tag: 's'},
        {label: '<small>мелк.</small>', tag: 'small', title: 'Маленький текст'},
        {label: '<svg width="16" height="16" viewBox="0 0 16 16" fill="currentColor" class="rotate90">\n' +
                '  <path d="M10.896 2H8.75V.75a.75.75 0 0 0-1.5 0V2H5.104a.25.25 0 0 0-.177.427l2.896 2.896a.25.25 0 0 0 .354 0l2.896-2.896A.25.25 0 0 0 10.896 2ZM8.75 15.25a.75.75 0 0 1-1.5 0V14H5.104a.25.25 0 0 1-.177-.427l2.896-2.896a.25.25 0 0 1 .354 0l2.896 2.896a.25.25 0 0 1-.177.427H8.75v1.25Zm-6.5-6.5a.75.75 0 0 0 0-1.5h-.5a.75.75 0 0 0 0 1.5h.5ZM6 8a.75.75 0 0 1-.75.75h-.5a.75.75 0 0 1 0-1.5h.5A.75.75 0 0 1 6 8Zm2.25.75a.75.75 0 0 0 0-1.5h-.5a.75.75 0 0 0 0 1.5h.5ZM12 8a.75.75 0 0 1-.75.75h-.5a.75.75 0 0 1 0-1.5h.5A.75.75 0 0 1 12 8Zm2.25.75a.75.75 0 0 0 0-1.5h-.5a.75.75 0 0 0 0 1.5h.5Z"></path>\n' +
                '</svg>', tag: 'center'},
        {label: '<svg aria-hidden="true" height="16" viewBox="0 0 16 16" width="16" data-view-component="true" class="octicon octicon-list-ordered">\n' +
                '    <path d="M5 3.25a.75.75 0 0 1 .75-.75h8.5a.75.75 0 0 1 0 1.5h-8.5A.75.75 0 0 1 5 3.25Zm0 5a.75.75 0 0 1 .75-.75h8.5a.75.75 0 0 1 0 1.5h-8.5A.75.75 0 0 1 5 8.25Zm0 5a.75.75 0 0 1 .75-.75h8.5a.75.75 0 0 1 0 1.5h-8.5a.75.75 0 0 1-.75-.75ZM.924 10.32a.5.5 0 0 1-.851-.525l.001-.001.001-.002.002-.004.007-.011c.097-.144.215-.273.348-.384.228-.19.588-.392 1.068-.392.468 0 .858.181 1.126.484.259.294.377.673.377 1.038 0 .987-.686 1.495-1.156 1.845l-.047.035c-.303.225-.522.4-.654.597h1.357a.5.5 0 0 1 0 1H.5a.5.5 0 0 1-.5-.5c0-1.005.692-1.52 1.167-1.875l.035-.025c.531-.396.8-.625.8-1.078a.57.57 0 0 0-.128-.376C1.806 10.068 1.695 10 1.5 10a.658.658 0 0 0-.429.163.835.835 0 0 0-.144.153ZM2.003 2.5V6h.503a.5.5 0 0 1 0 1H.5a.5.5 0 0 1 0-1h.503V3.308l-.28.14a.5.5 0 0 1-.446-.895l1.003-.5a.5.5 0 0 1 .723.447Z"></path>\n' +
                '</svg>', tag: 'olblock'},
        {label: '<svg aria-hidden="true" height="16" viewBox="0 0 16 16" width="16" data-view-component="true" class="octicon octicon-list-unordered">\n' +
                '    <path d="M5.75 2.5h8.5a.75.75 0 0 1 0 1.5h-8.5a.75.75 0 0 1 0-1.5Zm0 5h8.5a.75.75 0 0 1 0 1.5h-8.5a.75.75 0 0 1 0-1.5Zm0 5h8.5a.75.75 0 0 1 0 1.5h-8.5a.75.75 0 0 1 0-1.5ZM2 14a1 1 0 1 1 0-2 1 1 0 0 1 0 2Zm1-6a1 1 0 1 1-2 0 1 1 0 0 1 2 0ZM2 4a1 1 0 1 1 0-2 1 1 0 0 1 0 2Z"></path>\n' +
                '</svg>', tag: 'ulblock'},
        {label: '<svg aria-hidden="true" height="16" viewBox="0 0 16 16" width="16" data-view-component="true" class="octicon octicon-link">\n' +
                '    <path d="m7.775 3.275 1.25-1.25a3.5 3.5 0 1 1 4.95 4.95l-2.5 2.5a3.5 3.5 0 0 1-4.95 0 .751.751 0 0 1 .018-1.042.751.751 0 0 1 1.042-.018 1.998 1.998 0 0 0 2.83 0l2.5-2.5a2.002 2.002 0 0 0-2.83-2.83l-1.25 1.25a.751.751 0 0 1-1.042-.018.751.751 0 0 1-.018-1.042Zm-4.69 9.64a1.998 1.998 0 0 0 2.83 0l1.25-1.25a.751.751 0 0 1 1.042.018.751.751 0 0 1 .018 1.042l-1.25 1.25a3.5 3.5 0 1 1-4.95-4.95l2.5-2.5a3.5 3.5 0 0 1 4.95 0 .751.751 0 0 1-.018 1.042.751.751 0 0 1-1.042.018 1.998 1.998 0 0 0-2.83 0l-2.5 2.5a1.998 1.998 0 0 0 0 2.83Z"></path>\n' +
                '</svg>', tag: 'url'},
        {label: '―', tag: 'hr', single: 'true'},
        {label: '#', tag: 'code'},
        {label: '❏️', tag: 'quote'},
        {label: 'H3', tag: 'h3'},
        {label: 'H4', tag: 'h4'},
        {label: '⌘', mode: 'source'}
    ];

    // Скрытая пустая кнопка первой в панели: в некоторых мобильных браузерах первая кнопка
    // получает фокус при открытии панели, из-за чего срабатывало форматирование.
    let b = document.createElement('button');
    b.type = 'button'; // внутри <form> кнопка без type была бы submit-кнопкой по умолчанию
    b.innerHTML = '?';
    b.classList.add('hidden');
    toolbar.appendChild(b);
    b.onclick = () => {
        return false;
    }


    buttons.forEach(btn => {
        const b = document.createElement('button');
        b.type = 'button';
        b.innerHTML = btn.label;
        if (btn.title) b.title = btn.title;
        if (btn.mode === 'source') b.title = 'Исходный код (BB-разметка)';
        Object.assign(b.dataset, btn);
        toolbar.appendChild(b);
    });

    const editable = document.createElement('div');
    editable.className = 'wysiwyg-editor';
    editable.contentEditable = 'true';
    editable.tabIndex = 3;
    editable.innerHTML = bbToHtml(textarea.value || textarea.textContent || '');

    // вставляем
    textarea.parentNode.replaceChild(wrapper, textarea);
    wrapper.append(toolbar, editable, textarea);
    textarea.classList.add('hidden');
    // В режиме исходника поле растёт по тексту (прокручивается страница, панели остаются липкими)
    textarea._autoGrowHandler = () => autoGrowTextarea(textarea);
    textarea.addEventListener('input', textarea._autoGrowHandler);

    let sourceMode = false;

    // ========================
    // === обработка кнопок ===
    // ========================
    // preventDefault на mousedown не даёт панели забрать фокус у редактируемой области:
    // иначе выделение сбрасывается ещё до того, как отработает нажатие кнопки.
    toolbar.addEventListener('mousedown', e => e.preventDefault());
    toolbar.addEventListener('click', e => {
        const btn = e.target.closest('button');
        if (!btn) return;

        const {tag, insert, mode} = btn.dataset;

        if (mode === 'source') {
            sourceMode = !sourceMode;
            if (sourceMode) {
                // === в текстовый режим ===
                const html = editable.innerHTML
                textarea.value = htmlToBb(html);
                editable.classList.add('hidden');
                textarea.classList.remove('hidden');
                btn.textContent = '✨';
                btn.classList.add('is-active');
                btn.title = 'Визуальный режим';
                autoGrowTextarea(textarea);
                textarea.focus({preventScroll: true});
            } else {
                // === обратно в визуальный ===
                const bbText = textarea.value.replace(/\r\n?/g, '\n');
                editable.innerHTML = bbToHtml(bbText);
                textarea.classList.add('hidden');
                editable.classList.remove('hidden');
                btn.textContent = '⌘';
                btn.classList.remove('is-active');
                btn.title = 'Исходный код (BB-разметка)';
                editable.focus({preventScroll: true});
            }

            return;
        }


        if (sourceMode) {
            insertTagToTextarea(tag, insert);
            return;
        }

        editable.focus();
        if (tag) {
            if (tag === 'hr') {
                insertSingle(tag);
            } else if (tag === 'url') {
                insertLink();
            } else if (tag === 'quote') {
                insertQuote();
            } else if (tag === 'olblock') {
                insertListBlock('ol');
            } else if (tag === 'ulblock') {
                insertListBlock('ul');
            } else {
                toggleTag(tag);
            }
        } else if (insert) {
            insertPlain(insert);
        }
    });

    /**
     * Вставляет ссылку: адрес запрашивается через prompt(), текстом становится выделение.
     * @returns {void}
     */
    function insertLink() {
        const sel = window.getSelection();
        if (!sel.rangeCount) return;
        const range = sel.getRangeAt(0);
        const text = sel.toString();
        const url = prompt('Введите ссылку:', text.startsWith('http') ? text : 'https://');
        if (!url) return;

        const a = document.createElement('a');
        a.href = url;
        a.target = '_blank';
        a.textContent = text || url;

        range.deleteContents();
        range.insertNode(a);

        // установить курсор после ссылки
        range.setStartAfter(a);
        range.setEndAfter(a);
        sel.removeAllRanges();
        sel.addRange(range);
    }

    /**
     * Вставляет список. Работает в обоих режимах: в исходном коде — как BB-теги,
     * в визуальном — как элементы <ol>/<ul>.
     * @param {'ol'|'ul'} type
     * @returns {void}
     */
    function insertListBlock(type) {
        const sel = window.getSelection();

        if (sourceMode) {
            // режим plain text (BB-коды)
            const start = textarea.selectionStart;
            const text = textarea.value;

            const tpl =
                `[${type}]\n` +
                `[li][/li]\n` +
                `[li][/li]\n` +
                `[li][/li]\n` +
                `[/${type}]\n`;

            textarea.value = text.slice(0, start) + tpl + text.slice(start);
            textarea.selectionStart = textarea.selectionEnd = start + tpl.length;
            textarea.focus();
            return;
        }

        // режим WYSIWYG
        const range = sel.rangeCount ? sel.getRangeAt(0) : null;
        if (!range) return;

        const list = document.createElement(type);
        list.innerHTML =
            "<li></li><li></li><li></li>";

        range.deleteContents();
        range.insertNode(list);

        // ставим курсор внутрь первого li
        const firstLi = list.querySelector("li");
        if (firstLi) {
            const r = document.createRange();
            r.selectNodeContents(firstLi);
            r.collapse(true);
            sel.removeAllRanges();
            sel.addRange(r);
        }
    }


    /**
     * Вставляет блок цитаты. Текст кладётся через textContent, поэтому разметка внутри
     * цитаты не интерпретируется — это и требуется от [quote].
     * @returns {void}
     */
    function insertQuote() {
        const sel = window.getSelection();
        if (!sel.rangeCount) return;
        const range = sel.getRangeAt(0);
        const text = sel.toString() || 'Текст цитаты';

        const block = document.createElement('pre');
        block.textContent = text;

        range.deleteContents();
        range.insertNode(block);

        // поставить курсор после цитаты
        range.setStartAfter(block);
        range.setEndAfter(block);
        sel.removeAllRanges();
        sel.addRange(range);
    }

    /**
     * Вставляет одиночный тег без содержимого (сейчас — только [hr]).
     * В визуальном режиме сразу за <hr> убирается автоматически добавляемый браузером <br>,
     * иначе при каждой вставке накапливаются лишние пустые строки.
     * @param {string} tag
     * @returns {void}
     */
    function insertSingle(tag) {
        if (sourceMode) {
            // plain text mode
            const start = textarea.selectionStart;
            const text = textarea.value;
            const rep = `[${tag}]`;
            textarea.value = text.slice(0, start) + rep + text.slice(start);
            textarea.selectionStart = textarea.selectionEnd = start + rep.length;
            textarea.focus();
        } else {
            // wysiwyg mode
            const range = window.getSelection().getRangeAt(0);
            const hr = document.createElement('hr');
            range.insertNode(hr);

            const next = hr.nextSibling;
            if (next && next.nodeType === 1 && next.nodeName === 'BR') {
                next.parentNode.removeChild(next);
            }

            range.setStartAfter(hr);
            range.setEndAfter(hr);
            const sel = window.getSelection();
            sel.removeAllRanges();
            sel.addRange(range);
        }
    }

    /**
     * Включает или выключает форматирование для выделенного текста.
     *
     * Два разных пути: при наличии выделения элемент оборачивается (или разворачивается)
     * вручную — так поведение предсказуемо и не появляется лишних <span> со стилями.
     * Если выделения нет, используется устаревший document.execCommand: он умеет
     * «включить режим» для последующего ввода, чего вручную не сделать.
     * Стандартной замены execCommand на сегодня нет, во всех браузерах он ещё работает.
     *
     * @param {string} tag Имя HTML-тега: b, i, u, s, small.
     * @returns {void}
     */
    function toggleTag(tag) {
        const sel = window.getSelection();
        if (!sel.rangeCount) return;
        const range = sel.getRangeAt(0);

        // Если есть выделение — оборачиваем как раньше
        if (!sel.isCollapsed) {
            const ancestor = getAncestorWithTag(sel.focusNode, tag);
            if (ancestor) {
                unwrap(ancestor);
            } else {
                const el = document.createElement(tag);
                el.appendChild(range.extractContents());
                range.insertNode(el);
                sel.removeAllRanges();
                const r = document.createRange();
                r.selectNodeContents(el);
                sel.addRange(r);
            }
            return;
        }

        // === [small]: у execCommand нет такой команды, поэтому без выделения вставляем
        // заготовку «маленький текст» и выделяем её — ввод с клавиатуры заменит заготовку,
        // оставаясь внутри <small>. Если курсор уже внутри <small> — снимаем форматирование.
        if (tag === 'small') {
            const ancestor = getAncestorWithTag(sel.focusNode, tag);
            if (ancestor) {
                unwrap(ancestor);
                return;
            }
            const el = document.createElement('small');
            el.textContent = 'маленький текст';
            range.insertNode(el);
            sel.removeAllRanges();
            const r = document.createRange();
            r.selectNodeContents(el);
            sel.addRange(r);
            return;
        }

        // === если выделения нет — используем execCommand ===
        // execCommand устарел, но все еще работает с contentEditable
        editable.focus();
        if (tag === 'b') document.execCommand('bold');
        else if (tag === 'i') document.execCommand('italic');
        else if (tag === 'u') document.execCommand('underline');
        else if (tag === 's') document.execCommand('strikeThrough');
    }


    /**
     * Ищет ближайшего предка с указанным тегом, не выходя за пределы редактируемой области.
     * @param {Node} node Узел, от которого идёт подъём.
     * @param {string} tag Имя тега в нижнем регистре.
     * @returns {Element|null}
     */
    function getAncestorWithTag(node, tag) {
        while (node && node !== editable) {
            if (node.nodeType === 1 && node.tagName.toLowerCase() === tag) return node;
            node = node.parentNode;
        }
        return null;
    }

    /**
     * Убирает элемент, оставляя его содержимое на месте (снятие форматирования).
     * @param {Element} node
     * @returns {void}
     */
    function unwrap(node) {
        const parent = node.parentNode;
        while (node.firstChild) parent.insertBefore(node.firstChild, node);
        parent.removeChild(node);
    }

    // ===========================
    // === вставка BB в plain ====
    // ===========================
    /**
     * Вставка BB-тега в режиме исходного кода: оборачивает выделение либо ставит пустую
     * пару тегов и помещает курсор между ними.
     * @param {string} tag Имя тега.
     * @param {string} [insert] Готовый текст для вставки вместо парного тега.
     * @returns {void}
     */
    function insertTagToTextarea(tag, insert) {
        const start = textarea.selectionStart;
        const end = textarea.selectionEnd;
        const text = textarea.value;
        const sel = text.slice(start, end);
        let rep = '';

        if (tag) {
            if (tag === 'olblock') {
                rep =
                    `[ol]\n` +
                    `[li][/li]\n` +
                    `[li][/li]\n` +
                    `[li][/li]\n` +
                    `[/ol]\n`;
            } else if (tag === 'ulblock') {
                rep =
                    `[ul]\n` +
                    `[li][/li]\n` +
                    `[li][/li]\n` +
                    `[li][/li]\n` +
                    `[/ul]\n`;
            } else if (tag === 'url') {
                const url = prompt('Введите ссылку:');
                if (!url) return;
                rep = `[url=${url}]${sel}[/url]`;
            } else if (tag === 'hr') {
                rep = `[hr]\n`;
            } else {
                rep = `[${tag}]${sel}[/${tag}]`;
            }
        } else if (insert) {
            if (insert.includes('][') && sel) {
                const [open, close] = insert.split('][');
                rep = `${open}]${sel}[${close}`;
            } else rep = insert;
        }

        textarea.value = text.slice(0, start) + rep + text.slice(end);
        textarea.focus();
        textarea.selectionStart = textarea.selectionEnd = start + rep.length;
    }

    // =======================
    // === вставка простого текста ===
    // =======================
    /**
     * Вставляет произвольный текст в позицию курсора.
     * @param {string} text
     * @returns {void}
     */
    function insertPlain(text) {
        const range = window.getSelection().getRangeAt(0);
        range.deleteContents();
        range.insertNode(document.createTextNode(text));
        range.collapse(false);
    }

    // =======================
    // === поведение фокуса ===
    // =======================
    // Вставка из буфера обмена. Без перехвата браузер вставил бы «сырой» HTML
    // (<span style="...">, <font>, <meta> и т.п.), который при сохранении превращался бы
    // в мусорные теги. Прогоняем HTML через те же конвертеры: остаётся только то
    // форматирование, которое умеет разметка заметки. Обычный текст браузер вставляет сам.
    editable.addEventListener('paste', e => {
        const html = e.clipboardData && e.clipboardData.getData('text/html');
        if (!html) return;
        e.preventDefault();
        const clean = bbToHtml(htmlToBb(html));
        const sel = window.getSelection();
        if (!sel.rangeCount) return;
        const range = sel.getRangeAt(0);
        range.deleteContents();
        const frag = range.createContextualFragment(clean);
        const last = frag.lastChild;
        range.insertNode(frag);
        if (last) { // курсор — после вставленного
            range.setStartAfter(last);
            range.collapse(true);
            sel.removeAllRanges();
            sel.addRange(range);
        }
    });

    editable.addEventListener('mouseup', e => {
        e.stopPropagation();
        editable.focus({ preventScroll: true });
    });

    // конвертеры BB↔HTML
    /**
     * Разметка -> HTML для визуальной области редактора.
     *
     * Отличается от {@link bbcodeToHtml}: здесь результат должен быть РЕДАКТИРУЕМЫМ и
     * обратимым, поэтому не делается автолинковка и не добавляются служебные классы.
     * Экранирование &, <, > выполняется до подстановки тегов — по той же причине, что и там.
     *
     * Порядок замен важен: переводы строк вокруг блочных тегов (списки, заголовки)
     * съедаются намеренно, иначе при каждом переключении режимов текст «распухал» бы
     * лишними пустыми строками. Основная масса исправленных багов редактора — про это.
     *
     * @param {string} bb Текст в разметке.
     * @returns {string} HTML.
     */
    function bbToHtml(bb) {
        if(debugIsOn) console.debug('bbToHtml IN: '+bb);
        // noinspection HtmlUnknownTarget
        let res = bb
            .replace(/\r\n?/g, '\n')
            .replace(/^\n/, '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/\[url=(.*?)](.*?)\[\/url]/gi, '<a href="$1" target="_blank">$2</a>')
            .replace(/\[link=(.*?)](.*?)\[\/link]/gi, '<a href="$1" target="_blank">$2</a>')
            .replace(/\[justify](.*?)\[\/justify]/gis, '<div class="align-justify">$1</div>')
            .replace(/\[center](.*?)\[\/center]/gis, '<div class="align-center">$1</div>')
            .replace(/\[quote](.*?)\[\/quote]/gis, '<pre>$1</pre>')
            .replace(/\[code](.*?)\[\/code]/gis, '<code>$1</code>')
            .replace(/\n*\[ol]\n*/gi, '<ol>').replace(/\n*\[\/ol]\n*/gi, '</ol>')
            .replace(/\n*\[ul]\n*/gi, '<ul>').replace(/\n*\[\/ul]\n*/gi, '</ul>')
            .replace(/\s*\[li]/gi, '<li>').replace(/\[\/li]\n?/gi, '</li>')
            .replace(/\[h3]/gi, '<h3>').replace(/\[\/h3]\n?/gi, '</h3>')
            .replace(/\[h4]/gi, '<h4>').replace(/\[\/h4]\n?/gi, '</h4>')
            .replace(/\[b]/gi, '<b>').replace(/\[\/b]/gi, '</b>')
            .replace(/\[i]/gi, '<i>').replace(/\[\/i]/gi, '</i>')
            .replace(/\[u]/gi, '<u>').replace(/\[\/u]/gi, '</u>')
            .replace(/\[s]/gi, '<s>').replace(/\[\/s]/gi, '</s>')
            .replace(/\[small]/gi, '<small>').replace(/\[\/small]/gi, '</small>')
            .replace(/\s*\[hr]\s*\n?/gi, '<hr>')
            .replace(/\n/g, '<br>')
            .replace(/(<br\s*\/?>\s*)+$/gi, ''); // убрать все <br> в конце текста

        if(debugIsOn) console.debug("bbToHtml OUT: "+res);
        return res;
    }


    /**
     * HTML -> разметка, обратное преобразование при выходе из визуального режима
     * и при отправке формы.
     *
     * Основная сложность — <div>, которые браузеры сами создают в contentEditable при
     * нажатии Enter: первый <div> в тексте превращается в перевод строки, остальные
     * открывающие теги удаляются, а закрывающие дают перевод строки. Оставшиеся
     * неизвестные теги вырезаются, HTML-сущности возвращаются в обычные символы.
     *
     * @param {string} html Содержимое редактируемой области.
     * @returns {string} Текст в разметке.
     */
    function htmlToBb(html) {
        if(debugIsOn) console.debug('htmlToBb IN: '+html);
        let out = html
            .replace(/\r\n?/g, '\n')
            .replace(/<div class="align-center">(.*?)<\/div>/gis, '[center]$1[/center]')
            .replace(/<center>(.*?)<\/center>/gis, '[center]$1[/center]')
            .replace(/<div class="align-justify">(.*?)<\/div>/gis, '[justify]$1[/justify]')
            .replace(/<div[^>]*><br\s*\/?><\/div>/gi, '\n') // <div><br></div>
            .replace(/<div[^>]*>/i, '\n') // только первый в тексте <div...>, что бы не пропадал перевод после первой строки
            .replace(/<div[^>]*>/gi, '') // удаляем все открывающие <div
            .replace(/<\/p><\/div>/gi, '\n') // что бы не было двойного перевода
            .replace(/<\/div><\/div>/gi, '\n') // что бы не было двойного перевода
            .replace(/<\/div>/gi, '\n')
            .replace(/<br\s*\/?>/gi, '\n')
            .replace(/<p [^>]*>/gi, '\n')
            .replace(/<p>/gi, '\n')
            .replace(/<\/p>/gi, '\n')
            .replace(/<hr[^>]*>\s*(?:<br\s*\/?>|\n|\r\n?)+/gi, '<hr>')
            .replace(/<ol[^>]*>/gi, '\n[ol]\n').replace(/<\/ol>/gi, '[/ol]\n\n') // особое форматирование! Лишние \n потом чистятся при сохранении в postProcess!
            .replace(/<ul[^>]*>/gi, '\n[ul]\n').replace(/<\/ul>/gi, '[/ul]\n\n') // особое форматирование! Лишние \n потом чистятся при сохранении в postProcess!
            .replace(/<li[^>]*>/gi, '   [li]').replace(/<\/li>/gi, '[/li]\n')
            // Имя тега обязано заканчиваться пробелом или ">": иначе "<b" ловил бы <blockquote>,
            // "<i" — <img>/<input>, "<s" — <span style="..."> (мусор при вставке из буфера)
            .replace(/<b(?=[\s>])[^>]*>/gi, '[b]').replace(/<\/b>/gi, '[/b]')
            .replace(/<strong[^>]*>/gi, '[b]').replace(/<\/strong>/gi, '[/b]')
            .replace(/<h3[^>]*>/gi, '[h3]').replace(/<\/h3>/gi, '[/h3]\n')
            .replace(/<h4[^>]*>/gi, '[h4]').replace(/<\/h4>/gi, '[/h4]\n')
            .replace(/<i(?=[\s>])[^>]*>/gi, '[i]').replace(/<\/i>/gi, '[/i]')
            .replace(/<em[^>]*>/gi, '[i]').replace(/<\/em>/gi, '[/i]')
            .replace(/<u(?=[\s>])[^>]*>/gi, '[u]').replace(/<\/u>/gi, '[/u]')
            .replace(/<s(?=[\s>])[^>]*>/gi, '[s]').replace(/<\/s>/gi, '[/s]')
            .replace(/<small(?=[\s>])[^>]*>/gi, '[small]').replace(/<\/small>/gi, '[/small]')
            .replace(/<(?:strike|del)(?=[\s>])[^>]*>/gi, '[s]').replace(/<\/(?:strike|del)>/gi, '[/s]')
            .replace(/<a href="(.*?)".*?>(.*?)<\/a>/gi, '[url=$1]$2[/url]')
            .replace(/<pre>(.*?)<\/pre>/gis, '[quote]$1[/quote]')
            .replace(/<code[^>]*>(.*?)<\/code>/gis, '[code]$1[/code]')
            .replace(/<hr[^>]*>/gi, '\n[hr]\n')
            .replace(/\n+$/, '') // убрать переносы строки в конце текста
            .replace(/<\/?[^>]+>/g, ''); // убрать остаточные теги

        out = out
            .replace(/^\n/, '') // убрать первый перенос строки в самом начале текста
            .replace(/&nbsp;/gi, ' ')
            .replace(/&quot;/gi, '"')
            .replace(/&lt;/gi, '<')
            .replace(/&gt;/gi, '>')
            .replace(/&amp;/gi, '&'); // &amp; — последним, иначе "&amp;lt;" развернётся дважды

        if(debugIsOn) console.debug('htmlToBb OUT: '+out);
        return out;
    }

    /**
     * Финальная нормализация разметки перед сохранением: приводит переводы строк вокруг
     * блочных тегов к единому виду, чтобы текст не «рос» при многократном редактировании.
     * @param {string} bb
     * @returns {string}
     */
    function postProcess(bb) {
        if(debugIsOn) console.debug('postProcess IN: '+bb);
        let res = bb
            .replace(/\r\n?/g, '\n')
            .replace(/^\n/, '')
            .replace(/\[li]/gi, '[li]').replace(/\[\/li]\n*/gi, '[/li]')
            .replace(/\n?\[ol]\n*/gi, '[ol]').replace(/\n*\[\/ol]\n?/gi, '[/ol]')
            .replace(/\n?\[ul]\n*/gi, '[ul]').replace(/\n*\[\/ul]\n?/gi, '[/ul]')
            .replace(/\[h4]/gi, '[h4]').replace(/\[\/h4]\n*/gi, '[/h4]')
            .replace(/\[h3]/gi, '[h3]').replace(/\[\/h3]\n*/gi, '[/h3]');
        if(debugIsOn) console.debug('postProcess OUT: '+res);
        return res;
    }

    // Cинхронизация wysiwyg -> textarea при отправке формы
    const form = textarea.closest('form');
    if (form) {
        const handler = () => {
            //alert('debug: form submit action');
            const isVisible = !textarea.classList.contains('hidden');
            if (!isVisible) {
                textarea.value = htmlToBb(editable.innerHTML);
            }
            textarea.value = postProcess(textarea.value);
        };
        // сохраняем обработчик для последующего удаления
        textarea._wysiwygSubmitHandler = handler;
        form.addEventListener('submit', handler, {capture: true});
    }
}

/**
 * Возвращает <textarea> в исходное состояние и снимает всё, что добавил {@link makeWysiwyg}.
 * Снятие обработчика submit обязательно: он замыкает на конкретный экземпляр редактора,
 * и без удаления при повторной инициализации текст обрабатывался бы несколько раз.
 * @param {string} id id элемента <textarea>.
 * @returns {void}
 */
function destroyWysiwyg(id) {
    //alert('debug: destroyWysiwyg ' + id);
    const textarea = document.getElementById(id);
    if (!textarea || !textarea.dataset.wysiwygInit) return;
    //alert('debug: destroyWysiwyg DONE');

    // УДАЛЯЕМ обработчик submit
    const form = textarea.closest('form');
    if (form && textarea._wysiwygSubmitHandler) {
        form.removeEventListener('submit', textarea._wysiwygSubmitHandler, {capture: true});
        delete textarea._wysiwygSubmitHandler;
    }

    if (textarea._autoGrowHandler) {
        textarea.removeEventListener('input', textarea._autoGrowHandler);
        delete textarea._autoGrowHandler;
    }
    textarea.style.removeProperty('height');

    const wrapper = textarea.closest('.wysiwyg-wrapper');
    if (wrapper) wrapper.parentNode.replaceChild(textarea, wrapper);

    textarea.classList.remove('hidden');
    delete textarea.dataset.wysiwygInit;
}

/**
 * Подгоняет высоту textarea под содержимое (не меньше min-height из CSS).
 * Временный сброс высоты в 'auto' укоротил бы страницу, и браузер сбросил бы прокрутку вверх,
 * поэтому на время замера обёртка удерживает прежнюю высоту. Возвращать прокрутку через
 * window.scrollTo() нельзя: из-за scroll-behavior: smooth она анимируется и текст «дёргается».
 * @param {HTMLTextAreaElement} textarea
 * @returns {void}
 */
function autoGrowTextarea(textarea) {
    if (!textarea || textarea.classList.contains('hidden')) return;
    const wrapper = textarea.parentElement;
    wrapper.style.minHeight = wrapper.offsetHeight + 'px';
    textarea.style.height = 'auto';
    textarea.style.height = (textarea.scrollHeight + 2) + 'px';
    wrapper.style.minHeight = '';
}

/**
 * Показывает пользователю сообщение об ошибке API.
 *
 * Технические коды ошибок сервера переводятся в понятные объяснения; для нескольких
 * случаев добавляется подсказка о причине (расхождение системного времени, слишком
 * большой запрос, превышение лимита запросов).
 *
 * @param {string} prefix Контекст, в котором произошла ошибка (обычно имя операции).
 * @param {Object|undefined} data Ответ сервера либо объект ошибки от {@link sendRequest}.
 * @returns {void}
 */
function showError(prefix, data) {
    let error_message = prefix + ': Unknown error';
    if (data && typeof data === 'object' && data.error) {
        if (!data.msg) {
            data.msg = data.error;
        }

        if (data.error === 'timestamp_out_of_range') {
            error_message = data.msg + '\n\nВаше системное время сильно отличается (спешит или отстает) от времени на сервере. Проверьте дату и выполните синхронизацию времени';
        } else if (data.error === 'internal_error' && prefix === 'SQL error') {
            error_message = `Произошла внутренняя ошибка сервера: ${data.msg}. Попробуйте еще раз, если ошибка повторится - нужно обращаться к администратору сервера`;
        } else if (data.error === 'internal_error') {
            error_message = `Произошла внутренняя ошибка сервера: ${data.msg}`;
        } else if (data.error === 'missing_param') {
            if (!data.param) data.param = data.msg;
            error_message = `В вашем запросе отсутствует обязательный параметр: ${data.param}`;
        } else if (data.error === 'too_many_requests') {
            // noinspection JSUnresolvedReference
            let latter = (data.retry_after) ? `${data.retry_after} сек.` : 'какое-то время';
            error_message = `Количество запросов с вашего IP превышает установленные сервером ограничения.\n\n Пожалуйста, повторите попытку через ${latter}`;
        } else if (data.error === 'bad_signature') {
            error_message = `Сервер отказал в выполнении операции - не верная подпись запроса. Убедитесь, что на сервере сохранен правильный секретный ключ`;
        } else if (data.error === 'request_failed') {
            error_message = prefix + ': ' + 'Сетевая ошибка, не удалось выполнить запрос к серверу (DNS, SSL, сервер не доступен и т.д.).\n\nПопробуйте еще раз попозже, если ошибка повторяется - попробуйте подключиться к резервному серверу (в настройках)';
        } else if (data.error === 'unknown_operation') {
            error_message = `Запрошена не известная серверу операция. Проверьте параметр operation в вашем запросе`;
        } else if (data.error === 'invalid_json') {
            error_message = prefix + ': API сервер вернул не корректный JSON.\n\nВозможные причины ошибки:\n - внутренняя ошибка API сервера\n - не правильные настройки его хостинга\n - у вас в настройках указан не верный адрес API сервера';
        } else if (data.error === 'not_found' && prefix === 'get') {
            error_message = `Запрошенная заметка не найдена на сервере`;
        } else if (data.error === 'not_found' && prefix === 'modify') {
            error_message = `Не удалось сохранить изменения: заметка с указанным вами ID не найдена`;
        } else if (data.error === 'not_found' && prefix === 'delete') {
            error_message = `Удаление не удалось: заметка с указанным вами ID не найдена`;
        } else {
            error_message = prefix + ': ' + data.msg;
        }
    }
    alert(error_message);
}

/**
 * Подключает «глазки» показа пароля ко всем элементам с data-toggle.
 * Поле открывается только пока кнопка нажата (mousedown/touchstart -> mouseup/touchend),
 * чтобы фраза не осталась на экране случайно.
 * @returns {void}
 */
function initPasswordToggles() {
    // Находим ВСЕ элементы, которые являются кнопками "показать пароль"
    const toggles = document.querySelectorAll('[data-toggle]');

    toggles.forEach(toggle => {
        const targetId = toggle.dataset.toggle;
        const input = document.getElementById(targetId);
        if (!input) return;

        // Функции показать/спрятать
        const show = () => input.type = 'text';
        const hide = () => input.type = 'password';

        // Мышь
        toggle.addEventListener('mousedown', show);
        toggle.addEventListener('mouseup', hide);
        toggle.addEventListener('mouseleave', hide);

        // Сенсорные устройства
        toggle.addEventListener('touchstart', e => {
            e.preventDefault();
            show();
        });
        toggle.addEventListener('touchend', hide);
    });
}

/**
 * Регистрирует новый аккаунт на сервере.
 *
 * Единственная операция API без проверки подписи — проверять нечем, сервер ещё не знает
 * ключа пользователя и получает его именно этим запросом. Логин и ключ рассчитаны
 * клиентом из парольной фразы, поэтому «занять» чужой аккаунт можно только зная фразу.
 *
 * @param {string} apiUrl URL сервера.
 * @param {string} login Логин, выведенный из фразы.
 * @param {string} secretKey Ключ подписи, выведенный из фразы.
 * @param {{noConfirm?: boolean}} [options] noConfirm — не спрашивать подтверждение
 *        (используется при смене парольной фразы, где регистрация — служебный шаг).
 * @returns {Promise<boolean>} true — аккаунт создан.
 */
async function doSignup(apiUrl, login, secretKey, options = {}) {
    if (options.noConfirm || confirm('Такой пользователь не зарегистрирован на сервере\n\nХотите создать новый аккаунт с указанным ключом?')) {
        /**
         * @typedef {Object} signupResponse
         * @property {{title: string, text: string, tags: string, date_modified: string}} note
         * @property {boolean} ok
         * @property {string} error
         * @property {string} msg
         * @property {string} welcome_message
         */

        /** @type {signupResponse} */
        const res_reg = await sendRequest('signup', {user_secret_key: secretKey}, apiUrl, login, secretKey);
        if (res_reg && typeof res_reg === 'object' && res_reg.ok === true) {
            // Регистрация прошла успешно
            //alert("Регистрация прошла успешно");
            if (res_reg.welcome_message) alert(res_reg.welcome_message);
            if (debugIsOn) console.warn(`Выполнена регистрация на ${apiUrl} как ${login} с ключом ${secretKey}`);
            return true;
        } else {
            // Ошибка регистрации
            if (debugIsOn) console.warn(`Ошибка регистрации на ${apiUrl} как ${login} с ключом ${secretKey}: [${res_reg.error}] ${res_reg.msg}`);
            if (res_reg.error === 'too_many_requests') {
                alert(res_reg.msg);
            } else {
                showError("Ошибка регистрации", res_reg);
            }
            return false;
        }
    } else {
        // Пользователь не хочет регистрироваться
        if (debugIsOn) console.warn(`Пользователь ${login} отказался регистрироваться на ${apiUrl}`);
        return false
    }
}

/**
 * Распаковывает GZIP-архив бекапа в текст.
 * Основной путь — встроенный DecompressionStream; для старых браузеров предусмотрен
 * собственный распаковщик {@link ungzipFallback}.
 * @param {ArrayBuffer|Uint8Array} arrayBuffer Содержимое архива.
 * @returns {Promise<string>} Распакованный текст (UTF-8).
 * @throws {Error} Если данные не являются корректным GZIP.
 */
async function ungzip(arrayBuffer) {
    // 1) Если браузер поддерживает DecompressionStream
    if ('DecompressionStream' in window) {
        const ds = new DecompressionStream("gzip");
        const decompressed = new Response(
            new Blob([arrayBuffer]).stream().pipeThrough(ds)
        );
        return await decompressed.text();
    }

    // 2) Fallback: минимальный inflate-декодер (raw DEFLATE)
    // Реализуем распаковку gz вручную:
    return ungzipFallback(arrayBuffer);
}


// ---------------------------
// Fallback для браузеров без DecompressionStream
// (минимальная реализация inflate + gzip header parser)
// ---------------------------
/**
 * Запасная распаковка GZIP для браузеров без DecompressionStream.
 * Разбирает заголовок gzip (включая необязательные поля FEXTRA/FNAME/FCOMMENT/FHCRC),
 * отбрасывает 8 байт хвоста (CRC32 и размер) и передаёт тело в {@link tinyInflate}.
 * Контрольная сумма НЕ проверяется — целостность бекапа подтверждается HMAC-подписью
 * сервера и попыткой расшифровать записи.
 * Ветка используется редко и почти не покрыта проверками: при жалобах на бекап
 * со старых устройств смотреть в первую очередь сюда.
 * @param {ArrayBuffer|Uint8Array} arrayBuffer
 * @returns {string}
 * @throws {Error} Если сигнатура GZIP не совпала.
 */
function ungzipFallback(arrayBuffer) {
    const bytes = new Uint8Array(arrayBuffer);

    // ---- Парсим заголовок GZIP ----
    if (bytes[0] !== 0x1F || bytes[1] !== 0x8B) {
        throw new Error("Not a valid GZIP file");
    }

    let pos = 10; // пропускаем базовый заголовок gzip

    const FLG = bytes[3];

    if (FLG & 4) { // FEXTRA
        const xlen = bytes[pos] | (bytes[pos + 1] << 8);
        pos += 2 + xlen;
    }
    if (FLG & 8) { // FNAME
        // noinspection StatementWithEmptyBodyJS
        while (bytes[pos++] !== 0) ;
    }
    if (FLG & 16) { // FCOMMENT
        // noinspection StatementWithEmptyBodyJS
        while (bytes[pos++] !== 0) ;
    }
    if (FLG & 2) { // FHCRC
        pos += 2;
    }

    // ---- DEFLATE блок (тело) ----
    const compressedData = bytes.subarray(pos, bytes.length - 8);

    // ---- Мини-инфлейтер ----
    const decompressed = tinyInflate(compressedData);

    // Преобразуем байты -> строку
    return new TextDecoder("utf-8").decode(decompressed);
}


// ---------------------------
// Минимальный inflate-декодер (raw DEFLATE)
// ---------------------------
/**
 * Минимальная реализация алгоритма DEFLATE (RFC 1951) — распаковка «сырого» потока.
 * Поддерживает все три типа блоков: без сжатия, с фиксированными и с динамическими
 * кодами Хаффмана. Используется только как запасной вариант в {@link ungzipFallback}.
 * @param {Uint8Array} input Сжатые данные без заголовка gzip.
 * @returns {Uint8Array|number[]} Распакованные байты.
 * @throws {Error} При некорректных данных.
 */
function tinyInflate(input) {
    // Компактная JS-реализация inflate.
    // Работает со всеми DEFLATE потоками.

    /**
     * Прерывает распаковку с диагностическим сообщением.
     * @param {string} e
     * @throws {Error}
     */
    function error(e) {
        throw new Error(e);
    }

    /** Позиция чтения В БИТАХ (не в байтах) и накопитель распакованных байтов. */
    let ip = 0, out = [];

    /**
     * Читает один бит потока. DEFLATE упаковывает биты внутри байта от младшего
     * к старшему, поэтому индекс байта — это ip >> 3, а номер бита — ip & 7.
     * @returns {number} 0 или 1.
     */
    function readBit() {
        let r = (input[ip >> 3] >> (ip & 7)) & 1;
        ip++;
        return r;
    }

    /**
     * Читает n бит как целое число (младший бит первым).
     * @param {number} n
     * @returns {number}
     */
    function readBits(n) {
        let r = 0;
        for (let i = 0; i < n; i++) r |= readBit() << i;
        return r;
    }

    /**
     * Декодирует один символ по канонической таблице Хаффмана.
     * Биты кода читаются по одному, пока значение не попадёт в диапазон кодов текущей
     * длины; коды в DEFLATE читаются старшим битом вперёд, отсюда сдвиги.
     * @param {{count: number[], symbol: number[]}} tbl Таблица от {@link buildHuff}.
     * @returns {number} Код символа.
     */
    function readCode(tbl) {
        let code = 0, first = 0, idx = 0;
        for (let len = 1; len <= 15; len++) {
            // Код Хаффмана читается старшим битом вперёд: очередной бит кладётся в младший
            // разряд, а накопленное значение сдвигается влево в конце итерации (ниже).
            // Прежний вариант «<< (len - 1)» вместе с этим сдвигом ставил все биты в один разряд.
            code |= readBit();
            let count = tbl.count[len];
            if (code - first < count)
                return tbl.symbol[idx + (code - first)];
            idx += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        error("Invalid Huffman code");
    }

    /**
     * Строит каноническую таблицу Хаффмана по длинам кодов символов.
     * @param {number[]} lengths Длина кода для каждого символа (0 — символ не используется).
     * @returns {{count: number[], symbol: number[]}} Количество кодов каждой длины
     *          и символы, упорядоченные по возрастанию кода.
     */
    function buildHuff(lengths) {
        let count = new Array(16).fill(0);
        for (let len of lengths) count[len]++;
        count[0] = 0; // символы с длиной 0 кода не имеют

        // offs[len] — позиция первого символа с кодом длины len в массиве symbol.
        // Именно смещения (накопленные счётчики), а не значения канонических кодов:
        // readCode() ищет символ как symbol[сумма count[1..len-1] + (code - first)].
        let offs = new Array(16).fill(0);
        for (let i = 1; i < 15; i++) offs[i + 1] = offs[i] + count[i];

        let symbol = new Array(lengths.length);
        for (let i = 0; i < lengths.length; i++) {
            let len = lengths[i];
            if (len) symbol[offs[len]++] = i;
        }
        return {count, symbol};
    }

    /**
     * Распаковывает один блок DEFLATE. Поддерживаются все три типа: 0 — без сжатия,
     * 1 — фиксированные таблицы Хаффмана, 2 — динамические таблицы, передаваемые
     * в самом потоке.
     * @returns {number} Флаг BFINAL: 1, если блок последний.
     */
    function inflateBlock() {
        let type = readBits(2);

        if (type === 0) { // uncompressed
            ip = (ip + 7) & ~7;
            let len = input[ip >> 3] | (input[(ip >> 3) + 1] << 8);
            ip += 32;
            for (let i = 0; i < len; i++) out.push(input[(ip >> 3) + i]);
            ip += len << 3;
        } else {
            let litlen, dist;

            if (type === 1) {
                litlen = fixedLitLen;
                dist = fixedDist;
            } else {
                let hlit = readBits(5) + 257;
                let hdist = readBits(5) + 1;
                let hclen = readBits(4) + 4;

                const order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
                let cl = new Array(19).fill(0);
                for (let i = 0; i < hclen; i++) cl[order[i]] = readBits(3);

                let cltable = buildHuff(cl);
                let lengths = [];
                while (lengths.length < hlit + hdist) {
                    let sym = readCode(cltable);
                    if (sym < 16) {
                        lengths.push(sym);
                    } else if (sym === 16) {
                        let repeat = 3 + readBits(2);
                        let val = lengths[lengths.length - 1];
                        while (repeat--) lengths.push(val);
                    } else if (sym === 17) {
                        let repeat = 3 + readBits(3);
                        while (repeat--) lengths.push(0);
                    } else {
                        let repeat = 11 + readBits(7);
                        while (repeat--) lengths.push(0);
                    }
                }

                litlen = buildHuff(lengths.slice(0, hlit));
                dist = buildHuff(lengths.slice(hlit));
            }

            while (1) {
                let sym = readCode(litlen);
                if (sym < 256) {
                    out.push(sym);
                } else if (sym === 256) {
                    break;
                } else {
                    let lenIndex = sym - 257;
                    let length = LENGTH_BASE[lenIndex] + readBits(LENGTH_EXTRA[lenIndex]);

                    let dsym = readCode(dist);
                    let distance = DIST_BASE[dsym] + readBits(DIST_EXTRA[dsym]);

                    for (let i = 0; i < length; i++) {
                        out.push(out[out.length - distance]);
                    }
                }
            }
        }
    }

    // fixed trees
    const LENGTH_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    // Дополнительные биты кодов длины 257..285 по RFC 1951: по четыре кода на каждое значение 1..5
    const LENGTH_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    const DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    const DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

    // fixed litlen + dist
    let fl = new Array(288).fill(0).map((_, i) => i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
    let fd = new Array(32).fill(5);
    let fixedLitLen = buildHuff(fl);
    let fixedDist = buildHuff(fd);

    let final = 0;
    while (!final) {
        final = readBit();
        inflateBlock();
    }

    return new Uint8Array(out);
}

/**
 * Генерирует случайное целое число из указанного диапазона
 * @param min минимальное число диапазона
 * @param max максимальное число диапазона
 * @returns integer
 */
function rand(min, max) {
    return Math.floor(Math.random() * (max - min + 1)) + min;
}

/**
 * Кодирует UTF-8 строку в Base64.
 * Штатный btoa() работает только с однобайтовыми символами и падает на кириллице,
 * поэтому строка предварительно переводится в байты через TextEncoder.
 * @param {string} str
 * @returns {string}
 */
function base64encode(str) {
    return uint8ToBase64(new TextEncoder().encode(str));
}

/**
 * Ненавязчивое напоминание о резервной копии, выполняется при входе.
 *
 * Восстановить данные без бекапа невозможно в принципе: сервер хранит только шифротекст,
 * а ключ есть лишь у пользователя. Поэтому напоминание показывается, если с момента
 * последнего предупреждения прошло больше порога И данные с прошлого бекапа менялись.
 *
 * Все отметки хранятся в localStorage с суффиксом из последних трёх символов логина —
 * так разделяются несколько аккаунтов на одном устройстве, при этом сам логин в ключах
 * хранилища не раскрывается.
 *
 * @returns {Promise<void>}
 */
async function checkBackupDate() {
    // Проверка при входе: нужно ли предупреждать о бэкапе
    const X = 14; // Порог в днях (для бэкапа и предупреждений)
    const suffix = login.slice(-3);
    const dataChanged = localStorageGet('dataChanged_' + suffix);
    if (!dataChanged) {
        return;
    }
    /** @type {string} */
    const lastBackupDateStr = localStorageGet('lastBackupDate_' + suffix);
    /** @type {string} */
    const lastWarningDateStr = localStorageGet('lastWarningDate_' + suffix);
    const now = new Date();
    let daysSinceBackup = false;
    let daysSinceWarning = 0;

    if (lastBackupDateStr) {
        const lastBackupDate = new Date(lastBackupDateStr);
        daysSinceBackup = Math.floor((now - lastBackupDate) / (1000 * 60 * 60 * 24));
    }

    if (lastWarningDateStr) {
        const lastWarningDate = new Date(lastWarningDateStr);
        daysSinceWarning = Math.floor((now - lastWarningDate) / (1000 * 60 * 60 * 24));
    }

    if (!lastWarningDateStr || daysSinceWarning > X) {

        const message = (daysSinceBackup === false) ? `Похоже вы еще не создавали бекап данных для этого аккаунта. Хотите создать?` : `Вы создавали последний бекап данных ${daysSinceBackup} дн. назад. Хотите создать новый?`;
        if (confirm(message)) {
            // Инициируем создание бекапа
            switchTo(['loginArea', 'settingsArea', 'actionsArea']);
            document.getElementById('backupBtn').click();
        } else {
            // Пользователь отказался от бекапа, просто фиксируем дату предупреждение
            localStorageSet('lastWarningDate_' + suffix, now.toISOString());
        }
    }
}

/**
 * Оценивает сложность парольной фразы и рисует индикатор.
 *
 * Оценка нужна не для красоты: соль PBKDF2 детерминирована (см. {@link genKeys}), поэтому
 * стойкость всей схемы упирается в качество фразы. Результат сохраняется в
 * {@link scorePassphrase}, и при значении ниже 80% {@link doLogin} откажет во входе,
 * пока пользователь сознательно не отключит проверку в настройках.
 *
 * Составляющие оценки: длина (до 65%, но она НЕ учитывается, если в фразе меньше шести
 * различных символов — это отсекает «ааааааааааааааа»), наличие разных регистров, цифр,
 * спецсимволов и бонус за выполнение всех условий сразу.
 *
 * @param {string} inputId id поля ввода фразы.
 * @param {string} progressId id элемента индикатора.
 * @returns {void}
 */
function evaluatePassphrase(inputId, progressId) {
    const passphraseInput = document.getElementById(inputId);
    const progressBar = document.getElementById(progressId);

    const MAX_LENGTH_BASE = 50;      // за первые 15 символов
    const BONUS_PER_CHAR = 1;        // +1% за каждый символ сверх 15
    const MAX_LENGTH_TOTAL = 65;     // абсолютный потолок за длину

    const MAX_CASES = 10;
    const MAX_DIGITS = 10;
    const MAX_SPECIAL = 10;
    const BONUS_ALL = 10;

    const phrase = passphraseInput.value;
    let score = 0;

    // 1. Длина
    const length = phrase.length;
    let lengthScore;

    if (length <= 15) {
        lengthScore = (length / 15) * MAX_LENGTH_BASE;  // 0 → 50%
    } else {
        lengthScore = MAX_LENGTH_BASE + (length - 15) * BONUS_PER_CHAR;
        // Ограничиваем сверху 65%
        if (lengthScore > MAX_LENGTH_TOTAL) {
            lengthScore = MAX_LENGTH_TOTAL;
        }
    }

    // 1.1 Уникальные символы. Если меньше 5 - длинна не учитывается
    const uniqChars = new Set(phrase).size
    score += uniqChars;
    if (uniqChars > 5) {
        score += lengthScore;
    }

    // 2. Регистр букв (любой язык)
    const hasLower = /\p{Ll}/u.test(phrase);
    const hasUpper = /\p{Lu}/u.test(phrase);
    const caseScore = (hasLower && hasUpper) ? MAX_CASES :
        (hasLower || hasUpper) ? MAX_CASES / 2 : 0;
    score += caseScore;

    // 3. Цифры
    const hasDigits = /\d/.test(phrase);
    score += hasDigits ? MAX_DIGITS : 0;

    // 4. Спецсимволы и пробелы
    const hasSpecial = /[\p{Z}\p{P}\p{S}]/u.test(phrase);
    score += hasSpecial ? MAX_SPECIAL : 0;

    // 5. Бонус за выполнение всех условий
    const allMet = length >= 15 && hasLower && hasUpper && hasDigits && hasSpecial;
    if (allMet) {
        score += BONUS_ALL;
    }

    // Итоговый потолок — 100%
    score = Math.round(score);
    score = Math.min(100, score);

    // Обновление прогресс-бара
    progressBar.style.width = score + '%';
    scorePassphrase = score;

    let color;
    if (score < 30) color = '#ff4444';
    else if (score < 60) color = '#ff8c00';
    else if (score < 80) color = '#ccbb00';
    else if (score < 95) color = '#99cc00';
    else color = '#33aa33';

    progressBar.style.background = color;
}

// --- Обёртки над хранилищами браузера ---
// Обращаться к localStorage/sessionStorage напрямую нельзя: в приватном режиме, при
// запрете сторонних данных и при переполнении квоты они бросают исключения, которые
// иначе обрушили бы вход. Обёртки гасят ошибки и возвращают false, а вызывающий код
// продолжает работать без сохранения настроек.

/**
 * @param {string} keyName
 * @returns {string|null|false} false — хранилище недоступно.
 */
function localStorageGet(keyName) {
    try {
        return localStorage.getItem(keyName);
    } catch (e) {
        return false;
    }
}

/**
 * @param {string} keyName
 * @returns {string|null|false} false — хранилище недоступно.
 */
function sessionStorageGet(keyName) {
    try {
        return sessionStorage.getItem(keyName);
    } catch (e) {
        return false;
    }
}

/**
 * @param {string} keyName
 * @param {string} value
 * @returns {boolean} false — записать не удалось.
 */
function localStorageSet(keyName,value) {
    try {
        localStorage.setItem(keyName, value);
        return true;
    } catch (e) {
        return false;
    }
}

/**
 * @param {string} keyName
 * @param {string} value
 * @returns {boolean} false — записать не удалось.
 */
function sessionStorageSet(keyName,value) {
    try {
        sessionStorage.setItem(keyName, value);
        return true;
    } catch (e) {
        return false;
    }
}

/**
 * @param {string} keyName
 * @returns {void|false}
 */
function localStorageRemove(keyName) {
    try {
        return localStorage.removeItem(keyName);
    } catch (e) {
        return false;
    }
}

/**
 * @param {string} keyName
 * @returns {void|false}
 */
function sessionStorageRemove(keyName) {
    try {
        return sessionStorage.removeItem(keyName);
    } catch (e) {
        return false;
    }
}

/**
 * Буфер -> Base64. Применяется только к коротким значениям (идентификатор ключа
 * биометрии, соль); для длинных данных используйте {@link uint8ToBase64}, иначе
 * spread-оператор переполнит стек аргументов.
 * @param {ArrayBuffer|Uint8Array} buffer
 * @returns {string}
 */
function arrayBufferToBase64(buffer) {
    return btoa(String.fromCharCode(...new Uint8Array(buffer)));
}
/**
 * Base64 -> ArrayBuffer.
 * @param {string} b64
 * @returns {ArrayBuffer}
 */
function base64ToArrayBuffer(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
}

// =============================================================================================
// ==== БИОМЕТРИЯ (WebAuthn) для настройки «Сохранить секретную фразу» ==========================
// =============================================================================================
// Идея: аутентификатор устройства (Windows Hello, Touch/Face ID, датчик отпечатка) умеет по
// расширению PRF выдавать 32 стабильных байта, привязанных к паре «ключ + соль». Эти байты
// используются как ключ AES для шифрования парольной фразы в localStorage. Сам ключ нигде
// не хранится и выводится заново при каждом подтверждении личности, поэтому значение
// encData бесполезно и на другом устройстве, и без биометрии.
// Требуется HTTPS; rp.id привязан к домену, поэтому при переключении на другой сервер
// сохранённая фраза не переносится.

/**
 * Разовое создание passkey для устройства.
 * Сохраняет в localStorage идентификатор ключа (credId) и случайную соль (salt) —
 * оба значения не секретны и без подтверждения биометрии ничего не дают.
 * Запрашивается несколько алгоритмов подписи ради совместимости и расширение prf.
 * Если браузер явно сообщает, что PRF недоступен, регистрация считается неудачной:
 * без PRF стабильный ключ получить нельзя.
 * Раньше дополнительно запрашивалось hmacCreateSecret, а ключом служила подпись assertion.
 * Подпись каждый раз разная (challenge случайный), поэтому сохранённую фразу потом нельзя
 * было расшифровать. Этот запасной путь удалён.
 * @returns {Promise<string|false>} credId в Base64 либо false при отказе или ошибке.
 */
async function registerCredential() {
    const salt = crypto.getRandomValues(new Uint8Array(8));
    const randId = arrayBufferToBase64(salt).slice(0,3);

    let cred;
    try {
        cred = await navigator.credentials.create({
            publicKey: {
                challenge: crypto.getRandomValues(new Uint8Array(32)),
                rp: {name: 'SMemo Service', id: location.hostname},
                user: {
                    id: crypto.getRandomValues(new Uint8Array(16)),
                    name: "SMemo User " + randId,
                    displayName: "SMemo user"
                },
                pubKeyCredParams: [
                    {alg: -8, type: "public-key"},   // EdDSA (современный, предпочтительный)
                    {alg: -7, type: "public-key"},   // ES256 (базовый, широкий охват)
                    {alg: -257, type: "public-key"}, // RS256 (legacy RSA)
                ],
                authenticatorSelection: {
                    authenticatorAttachment: "platform",
                    userVerification: "required",
                    residentKey: "required"
                },
                extensions: {
                    prf: {eval: {first: salt}}
                }
            }
        });
    } catch (err) {
        console.warn("registerCredential():", err.name, err.message);

        switch (err.name) {
            case "NotAllowedError":
                alert("Вы отменили создание passkey");
                break;
            case "InvalidStateError":
                alert("У вас уже есть passkey для этого сайта. Попробуйте войти.");
                break;
            case "NotSupportedError":
                alert("Ваше устройство или браузер не поддерживает passkey");
                break;
            default:
                alert("Ошибка создания passkey: " + err.message);
        }
        return false;
    }
    // Поддержка PRF. Отсутствие prf в ответе = браузер не знает расширения; enabled === false =
    // аутентификатор его не поддерживает. Если enabled не указан — окончательно выяснится при
    // первом getBioKeyFromUser(), который в этом случае сам отключит настройку.
    const prfExt = cred.getClientExtensionResults().prf;
    if (!prfExt || prfExt.enabled === false) {
        console.warn("registerCredential(): PRF не поддерживается", prfExt);
        alert("Ваше устройство или браузер не умеет получать ключ шифрования из биометрии (WebAuthn PRF), сохранить фразу на нём не получится");
        return false;
    }

    localStorageSet("credId", arrayBufferToBase64(cred.rawId));
    localStorageSet("salt", arrayBufferToBase64(salt));
    return arrayBufferToBase64(cred.rawId);
}

/**
 * Запрашивает у пользователя биометрию и получает от аутентификатора 32 байта ключа.
 *
 * Ошибки НЕ показываются пользователю и не бросаются: сюда штатно попадают отмена
 * подтверждения и ситуация, когда passkey был удалён из системы. Вызывающий код
 * трактует false как «сохранённой фразой воспользоваться нельзя» и показывает обычную
 * форму входа.
 *
 * @returns {Promise<ArrayBuffer|false>} Сырые байты ключа либо false.
 */
async function getBioKeyFromUser(){
    const credId = localStorageGet("credId");
    const salt = localStorageGet("salt");
    if (!credId || !salt) {
        console.log('getBioKey: в localStorage нет сохраненных данных (credId, salt) для запроса ключа биометрии');
        return false; // нет данных для запроса ключа биометрии
    }

    let assertion;
    try {
        assertion = await navigator.credentials.get({
            publicKey: {
                challenge: crypto.getRandomValues(new Uint8Array(32)),
                allowCredentials: [{
                    type: "public-key",
                    id: base64ToArrayBuffer(credId)
                }],
                userVerification: "required",
                extensions: {
                    prf: {eval: {first: base64ToArrayBuffer(salt)}}
                }
            }
        });
    } catch (err) {
        /*
        switch (err.name) {
            case "NotAllowedError":
                alert("Вы отменили создание passkey");
                break;
            case "InvalidStateError":
                alert("У вас уже есть passkey для этого сайта. Попробуйте войти.");
                break;
            case "NotSupportedError":
                alert("Ваше устройство или браузер не поддерживает passkey");
                break;
            default:
                alert("Ошибка создания passkey: " + err.message);
        }
        */
        console.warn("Ошибка получения ключа биометрии от пользователя (" + err.name + "): "+err.message);
        return false;
    }

    const ext = assertion.getClientExtensionResults();
    if (!ext.prf?.results?.first) {
        // Биометрия подтверждена, но PRF не вернул ключ — устройство его не поддерживает
        // (например, фраза была «сохранена» старым запасным путём через hmacCreateSecret).
        // Повторять бессмысленно: отключаем настройку, чтобы не запрашивать биометрию впустую
        // при каждом входе. Регистрация и сохранённая фраза удаляются.
        console.warn("getBioKey: аутентификатор не вернул PRF, сохранение фразы отключено");
        disableSavePassphrase();
        alert("Ваше устройство или браузер не умеет получать ключ шифрования из биометрии (WebAuthn PRF). Сохранение секретной фразы отключено");
        return false;
    }
    return ext.prf.results.first; // 32 байта (ArrayBuffer)
}

/**
 * Полностью отключает «Сохранить секретную фразу» на этом устройстве: снимает галочку,
 * записывает настройку и удаляет сохранённую фразу и данные регистрации passkey.
 * @returns {void}
 */
function disableSavePassphrase() {
    settingSavePassphrase = '0';
    localStorageSet('savePassphrase', '0');
    localStorageRemove('encData');
    localStorageRemove('credId');
    localStorageRemove('salt');
    const checkbox = document.getElementById('savePassphrase');
    if (checkbox) checkbox.checked = false;
}

/**
 * Пересчитывает и показывает иконки-«отпечаток» введённой фразы во всех указанных местах.
 * @param {string|string[]} targetIds id элемента или список id для вывода иконок.
 * @param {string} value Текущее значение поля ввода фразы.
 * @returns {Promise<void>}
 */
async function updateSecretIcons(targetIds, value) {
    let icons = '';
    if (value) {
        const hash = await sha256(value);
        icons = sha256ToIcons(hash, 4);
    }

    // Поддерживаем и строку, и массив
    const ids = Array.isArray(targetIds) ? targetIds : [targetIds];

    ids.forEach(id => {
        const el = document.getElementById(id);
        if (el) el.textContent = icons;
    });
}

/**
 * Выводит из парольной фразы все ключевые сущности пользователя. Центральная функция
 * всей схемы безопасности.
 *
 * Цепочка вычислений:
 *   encryptionKey = PBKDF2(фраза, соль = sha256(фраза), 100 000 итераций)  — «корень»
 *   h1 = sha256(encryptionKey) -> secretKey = последние 15 символов   (ключ подписи запросов)
 *   h2 = sha256(h1)            -> aesSalt   = последние 15 символов   (соль для ключа AES)
 *   h3 = sha256(h2)            -> login     = последние 15 символов   (идентификатор на сервере)
 *   aesKey = PBKDF2(encryptionKey, aesSalt) ; ENC = makeEncState(encryptionKey)
 *
 * Ключевые следствия:
 *  - логин и ключи ОДНОЗНАЧНО определяются фразой, поэтому сменить фразу, сохранив аккаунт,
 *    невозможно: процедура «смены пароля» физически переносит данные в другой аккаунт;
 *  - login выводится последним в цепочке, поэтому знание логина (он уходит на сервер)
 *    не помогает восстановить ни ключ подписи, ни тем более ключ шифрования;
 *  - любое изменение параметров этой функции сделает недоступными все существующие данные
 *    всех пользователей.
 *
 * @param {string} passphrase Парольная фраза.
 * @returns {Promise<[string, string, CryptoKey, {encodeForIndex: function(string): Promise<string>, codesLen: number}]>}
 *          Кортеж [login, secretKey, aesKey, ENC].
 */
async function genKeys(passphrase) {
    let encryptionKey = await deriveClientKeyHex(passphrase, await sha256(passphrase), 100000); // делаем "дорогим" прямой перебор
    let encryptionKey2 = await sha256(encryptionKey); // "второй" хеш
    const secretKey = encryptionKey2.slice(-15); // последние 15 символов
    encryptionKey2 = await sha256(encryptionKey2); // "второй" хеш
    const aesSalt = encryptionKey2.slice(-15); // соль для шифрования - 15 знаков
    encryptionKey2 = await sha256(encryptionKey2); // "второй" хеш
    const login = encryptionKey2.slice(-15); // идентификатор пользователя - 15 знаков
    const aesKey = await getAesKey(encryptionKey, aesSalt);
    const ENC = await makeEncState(encryptionKey); // Инициация детерминированного шифрования
    return [login, secretKey, aesKey, ENC];
}

/**
 * Универсальное пакетное обновление DOM-элементов
 * Поддерживает:
 *   - простые свойства (value, disabled, textContent)
 *   - вложенные (style.width, style.backgroundColor)
 *   - dataset (dataset.id)
 *   - classList.add/remove/toggle
 */
function updateElements(updates) {
    // Если передан один набор — оборачиваем в массив
    const list = Array.isArray(updates) && !Array.isArray(updates[0]) ? [updates] : updates;

    for (const item of list) {
        // item должен быть массивом длиной 3 или 4
        if (!Array.isArray(item) || item.length < 3 || item.length > 4) {
            console.warn('batchUpdate: неверный формат элемента:', item);
            continue;
        }

        let targetIds = item[0];
        const path = item[1];
        const value = item[2];
        /** @type {string} */
        const method = item[3]; // опционально: 'add', 'remove', 'toggle'

        // Нормализуем IDs → всегда массив
        if (!Array.isArray(targetIds)) {
            targetIds = [targetIds];
        }

        for (const id of targetIds) {
            if (!id) continue;

            const el = document.getElementById(id);
            if (!el) {
                console.warn(`batchUpdate: элемент #${id} не найден`);
                continue;
            }

            try {
                // 1. Простое свойство без точки
                if (typeof path === 'string' && !path.includes('.')) {
                    if (path === 'classList' && ['add', 'remove', 'toggle'].includes(method)) {
                        el.classList[method](value);
                    } else if (path in el) {
                        el[path] = value;
                    } else {
                        el.setAttribute(path, value);
                    }
                    continue;
                }

                // 2. Точечная нотация: style.width, dataset.xxx
                if (typeof path === 'string' && path.includes('.')) {
                    const parts = path.split('.');
                    let current = el;
                    let resolved = true;

                    for (let i = 0; i < parts.length - 1; i++) {
                        current = current[parts[i]];
                        if (!current) {
                            console.warn(`batchUpdate: ошибка при установке ${path} у #${id}`);
                            resolved = false;
                            break; // переходим к следующему элементу, а не выходим из всей функции
                        }
                    }

                    if (resolved) current[parts[parts.length - 1]] = value;
                }

            } catch (err) {
                console.warn(`batchUpdate: ошибка при установке ${path} у #${id}`, err);
            }
        }
    }
}

/**
 * Разворачивает составные теги перед записью в поисковый индекс.
 *
 * Кодировщик учитывает позицию символа в слове, поэтому найти «проект» внутри тега
 * «работа_проект» невозможно. Решение: в индекс дополнительно кладутся все части
 * составного тега как самостоятельные слова. Пользователь этих добавленных частей не
 * видит — в зашифрованном поле rtags остаётся исходная строка.
 *
 * Вызывать ВЕЗДЕ, где строится индекс tags: форма редактирования, импорт JSON, смена
 * парольной фразы (там индекс пересобирается из rtags, и без expandTags части теряются).
 *
 * @param {string} text Теги через запятую или пробел.
 * @returns {string} Исходные теги плюс части составных, без дублей, через запятую.
 */
function expandTags(text) {
    // Разбиваем по запятым и пробелам — универсально
    const tags = text
        .split(/\s*,\s*|\s+/)   // разделяем по "," или пробелам
        .map(t => t.trim())
        .filter(Boolean);

    const result = new Set(tags); // добавляем все исходные теги

    // Проходим по каждому тегу и добавляем части от тех, что с подчёркиванием
    tags.forEach(tag => {
        if (tag.includes('_')) {
            tag.split('_')
                .map(part => part.trim())
                .filter(Boolean)
                .forEach(part => result.add(part));
        }
    });

    // Возвращаем отсортированный список без дублей
    return Array.from(result).join(', ');
}

/**
 * Копирует текст элемента в буфер обмена и показывает всплывающую подсказку
 * «скопировано» рядом с ним. Используется для быстрого копирования ID заметки.
 * @param {Event} event Событие клика; обработчик должен быть навешан на сам элемент.
 * @returns {void}
 */
function copyText(event) {
    const el = event.currentTarget; // элемент, на котором висит обработчик
    const text = el.textContent.trim();

    navigator.clipboard.writeText(text).then(() => {
        let tooltip = el.nextElementSibling;
        if (!tooltip || !tooltip.classList.contains('tooltip')) {
            tooltip = document.createElement('span');
            tooltip.className = 'tooltip';
            el.after(tooltip);
        }

        tooltip.textContent = 'скопировано';

        tooltip.classList.remove('is-visible');
        tooltip.offsetHeight; // reflow для перезапуска transition
        tooltip.classList.add('is-visible');

        clearTimeout(tooltip._hideTimer);
        tooltip._hideTimer = setTimeout(() => {
            tooltip.classList.remove('is-visible');
        }, 1000);
    });
}


/**
 * Перенабирает текст в другой раскладке клавиатуры (стандартные английская QWERTY и
 * русская ЙЦУКЕН): возвращает то, что получилось бы, если нажимать те же клавиши в другой
 * раскладке. Например, "ghbdtn" -> "привет", "руддщ" -> "hello", "[kt," -> "хлеб".
 *
 * Направление выбирается по преобладающему алфавиту: если кириллических букв больше,
 * чем латинских, — русская -> английская, иначе английская -> русская. Символы, которых
 * нет в исходной раскладке (цифры, пробелы, "+", "-", буквы другого алфавита), остаются
 * как есть, поэтому операторы BOOLEAN MODE в начале слов не страдают.
 *
 * Учитываются и Shift-символы, которые в раскладках различаются:
 * @ <-> ", # <-> №, $ <-> ;, ^ <-> :, & <-> ?, | <-> /.
 *
 * @param {string} text Исходный текст.
 * @returns {string} Текст в другой раскладке.
 */
function switchKeyboardLayout(text) {
    // Строки сопоставлены посимвольно: одна и та же клавиша в обеих раскладках.
    const en = "`qwertyuiop[]asdfghjkl;'zxcvbnm,./" +
        '~QWERTYUIOP{}ASDFGHJKL:"ZXCVBNM<>?' +
        '@#$^&|';
    const ru = 'ёйцукенгшщзхъфывапролджэячсмитьбю.' +
        'ЁЙЦУКЕНГШЩЗХЪФЫВАПРОЛДЖЭЯЧСМИТЬБЮ,' +
        '"№;:?/';

    const str = String(text);
    const cyr = (str.match(/[а-яё]/gi) || []).length;
    const lat = (str.match(/[a-z]/gi) || []).length;
    const [from, to] = (cyr > lat) ? [ru, en] : [en, ru];

    const map = new Map();
    for (let i = 0; i < from.length; i++) map.set(from[i], to[i]);

    let out = '';
    for (const ch of str) out += map.has(ch) ? map.get(ch) : ch;
    return out;
}


// =============================================================================================
// ==== АППАРАТНЫЕ КЛЮЧИ FIDO2 / YubiKey (WebAuthn PRF) — вход без ввода секретной фразы ========
// =============================================================================================
// Идея. Модель аккаунта не меняется: всё по-прежнему выводится из парольной фразы P
// (genKeys). Аппаратный ключ лишь ХРАНИТ P в зашифрованном виде и позволяет достать её
// на любом устройстве.
//
// Ключ умеет одну нужную нам операцию — PRF (на уровне CTAP: hmac-secret): на одну и ту же
// «соль» он всегда возвращает одни и те же 32 байта R, вычисленные из секрета, который
// никогда не покидает ключ. Соль у нас фиксированная (FIDO_PRF_SALT_LABEL), поэтому на
// любом устройстве один и тот же ключ даёт один и тот же R. Из R через HKDF выводятся:
//   fidoId  — 64 hex, «номер коробки»; его можно показывать серверу;
//   wrapKey — AES-GCM 256, им зашифрована P; не покидает браузер.
// На сервере (таблица fido_keys) лежит wrapped = AES-GCM(wrapKey, P) под номером fidoId.
//
// Привязка: create() → get() (PRF) → fidoId, wrapKey → fido_add(fidoId, wrapped, ...).
// Вход:     get() без allowCredentials (ключ discoverable) → R → fidoId, wrapKey →
//           fido_fetch(fidoId) (анонимно) → расшифровка wrapped → P → обычный doLogin(P).
// У каждого физического ключа свой секрет, а значит свои R, fidoId и wrapKey: ключей можно
// привязать несколько, в каждой «коробке» лежит одна и та же P.
//
// Важно:
//  - userVerification: 'required' везде. У hmac-secret РАЗНЫЕ секреты для входа с PIN и без
//    него — смешение режимов дало бы другой R, и ключ «перестал бы подходить»;
//  - подписи WebAuthn (assertion/attestation) здесь не проверяются и не нужны: безопасность
//    держится на секретности R, а не на подписи;
//  - rp.id = текущий домен: ключ, привязанный на одном адресе клиента, на другом не найдётся;
//  - если сменить FIDO_PRF_SALT_LABEL или строки info в HKDF, все привязанные ключи
//    перестанут работать. Менять только вместе с миграцией (новая версия «v2»).

/** Метка, из которой получается фиксированная соль PRF. НЕ МЕНЯТЬ (см. выше). */
const FIDO_PRF_SALT_LABEL = 'smemo/fido/prf/v1';

/**
 * Есть ли в браузере WebAuthn вообще. Поддержку именно PRF так заранее не узнать —
 * она выясняется при первом обращении к ключу.
 * @returns {boolean}
 */
function fidoIsSupported() {
    return !!(window.isSecureContext && window.PublicKeyCredential && navigator.credentials);
}

/**
 * Фиксированная соль для PRF: sha256 от {@link FIDO_PRF_SALT_LABEL}.
 * @returns {Promise<Uint8Array>} 32 байта.
 */
async function fidoPrfSalt() {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(FIDO_PRF_SALT_LABEL)));
}

/**
 * Выводит из ответа PRF идентификатор «коробки» и ключ её шифрования.
 * Оба значения независимы: по fidoId нельзя восстановить ни R, ни wrapKey.
 * @param {ArrayBuffer|Uint8Array} prfOutput 32 байта ответа PRF.
 * @returns {Promise<{fidoId: string, wrapKey: CryptoKey}>}
 */
async function fidoDeriveKeys(prfOutput) {
    const enc = new TextEncoder();
    const ikm = await crypto.subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveBits', 'deriveKey']);
    const salt = new Uint8Array(0);
    const idBits = await crypto.subtle.deriveBits(
        {name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('smemo/fido/id/v1')}, ikm, 256);
    const wrapKey = await crypto.subtle.deriveKey(
        {name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('smemo/fido/wrap/v1')}, ikm,
        {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
    return {fidoId: bytesToHex(idBits), wrapKey};
}

/**
 * Запрашивает у ключа подтверждение (PIN + касание) и ответ PRF на фиксированную соль.
 * Исключения navigator.credentials.get() пробрасываются вызывающему.
 * @param {ArrayBuffer|null} [credId] Конкретная регистрация (при привязке или повторном
 *        адресном запросе). Без неё браузер сам ищет на ключе discoverable-регистрацию
 *        для этого сайта (при входе) и при нескольких — предлагает выбрать.
 * @returns {Promise<{prf: ArrayBuffer|null, rawId: ArrayBuffer}>} 32 байта ответа PRF
 *          (null, если ключ/браузер его не вернул) и id выбранной регистрации.
 */
async function fidoGetPrf(credId = null) {
    const publicKey = {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId: location.hostname,
        userVerification: 'required',
        timeout: 120000,
        hints: ['security-key'],
        extensions: {prf: {eval: {first: await fidoPrfSalt()}}}
    };
    if (credId) publicKey.allowCredentials = [{type: 'public-key', id: credId}];

    const assertion = await navigator.credentials.get({publicKey});
    return {
        prf: assertion.getClientExtensionResults().prf?.results?.first || null,
        rawId: assertion.rawId
    };
}

/**
 * Понятное сообщение для ошибок WebAuthn.
 * @param {Error} err
 * @returns {string}
 */
function fidoErrorMessage(err) {
    switch (err && err.name) {
        case 'NotAllowedError':
            return 'Операция отменена, истекло время ожидания или на ключе нет подходящей регистрации для этого сайта';
        case 'InvalidStateError':
            return 'Этот ключ уже привязан к вашему аккаунту';
        case 'NotSupportedError':
            return 'Ваш браузер или ключ не поддерживает нужные функции (нужен ключ FIDO2 с установленным PIN)';
        case 'SecurityError':
            return 'Браузер запретил операцию для этого адреса (нужен HTTPS и корректный домен)';
        default:
            return 'Ошибка ключа безопасности: ' + (err && err.message ? err.message : err);
    }
}

/**
 * Вход по аппаратному ключу: достаёт парольную фразу из «коробки» на сервере и выполняет
 * обычный {@link doLogin}. Работает на любом устройстве — заранее ничего хранить не нужно.
 * @param {Event} [e]
 * @returns {Promise<void>}
 */
async function fidoLogin(e) {
    if (e) e.preventDefault();
    if (!fidoIsSupported()) {
        alert('Ваш браузер не поддерживает вход по ключу безопасности (WebAuthn). Нужен современный браузер и HTTPS');
        return;
    }

    let prf, rawId;
    try {
        ({prf, rawId} = await fidoGetPrf());
    } catch (err) {
        console.warn('fidoLogin:', err.name, err.message);
        alert(fidoErrorMessage(err));
        return;
    }

    // Если на ключе несколько регистраций для этого сайта, некоторые платформы (iOS/WebKit)
    // перебирают их через getNextAssertion и отдают выход hmac-secret только для первой
    // (YubiKey возвращает регистрации от новой к старой — поэтому «работает только последний
    // привязанный аккаунт»). Выбранную пользователем регистрацию мы знаем по rawId, так что
    // запрашиваем PRF повторно адресно, через allowCredentials: без перебора hmac-secret
    // приходит всегда. Цена — второе касание ключа, и только в этом случае.
    if (!prf && rawId) {
        console.warn('fidoLogin: в ответе нет PRF, повторяем запрос адресно для выбранной регистрации');
        try {
            ({prf} = await fidoGetPrf(rawId));
        } catch (err) {
            console.warn('fidoLogin (повтор):', err.name, err.message);
            alert(fidoErrorMessage(err));
            return;
        }
    }
    if (!prf) {
        alert('Ключ или браузер не поддерживает получение ключа шифрования (расширение PRF / hmac-secret). Войдите по секретной фразе');
        return;
    }

    const {fidoId, wrapKey} = await fidoDeriveKeys(prf);
    const server = selectApiServer.value;
    // Анонимная операция: логина ещё нет, сервер подпись не проверяет
    const res = await sendRequest('fido_fetch', {fido_id: fidoId}, server, '', '');
    if (!res || typeof res !== 'object' || res.ok !== true || !res.blob) {
        if (res && res.error === 'not_found') {
            alert('Этот ключ не привязан ни к одному аккаунту на выбранном сервере.\n\nВойдите по секретной фразе и привяжите ключ в настройках («Ключи безопасности»). Если ключ привязан недавно на основном сервере — резервный получит его после синхронизации');
        } else if (res && res.error === 'unknown_operation') {
            alert('Выбранный сервер не поддерживает вход по ключу безопасности (устаревшая версия API)');
        } else {
            showError('Вход по ключу', res);
        }
        return;
    }

    const passphrase = await decryptText(res.blob, wrapKey);
    if (passphrase === '[Corrupted data]' || passphrase === '[Corrupted data / invalid key]' || !passphrase) {
        alert('Не удалось расшифровать сохранённую фразу этим ключом. Войдите по секретной фразе и привяжите ключ заново');
        return;
    }

    // Дальше — как автологин из сохранённой фразы: подставляем фразу в форму (для иконок,
    // смены фразы и привязки новых ключей) и выполняем обычный вход.
    document.getElementById('passphrase').value = passphrase;
    document.getElementById('passphrase').dispatchEvent(new Event('input', {bubbles: true}));
    evaluatePassphrase('passphrase', 'progress');
    await doLogin(passphrase, false, {skipScoreCheck: true});
}

/**
 * Показывает форму управления ключами и загружает их список.
 * @param {Event} [e]
 * @returns {Promise<void>}
 */
async function showFidoArea(e) {
    if (e) e.preventDefault();
    if (!isLoggedIn || !login) {
        alert(messagePleaseLoginFirst);
        return;
    }
    switchTo('fidoArea');
    document.getElementById('doFidoAddBtn').disabled = !fidoIsSupported();
    updateElements([['fidoStatus', 'textContent', fidoIsSupported() ? '' : 'Этот браузер не поддерживает WebAuthn — привязать ключ здесь не получится']]);
    await fidoRenderList();
}

/**
 * Загружает и выводит список привязанных ключей. Названия расшифровываются ключом аккаунта
 * и вставляются через textContent (недоверенные данные).
 * @returns {Promise<Array<{fido_id: string, cred_id: string}>|false>} Список ключей или false при ошибке.
 */
async function fidoRenderList() {
    const box = document.getElementById('fidoList');
    box.textContent = 'Загрузка списка ключей...';

    const res = await sendRequest('fido_list', {}, apiUrl, login, secretKey);
    box.textContent = '';
    if (!res || typeof res !== 'object' || res.ok !== true || !Array.isArray(res.keys)) {
        if (res && res.error === 'unknown_operation') {
            box.textContent = 'Сервер не поддерживает ключи безопасности (устаревшая версия API)';
        } else {
            showError('Ключи безопасности', res);
        }
        return false;
    }

    if (!res.keys.length) {
        const empty = document.createElement('div');
        empty.className = 'note';
        empty.textContent = 'Ключи ещё не привязаны';
        box.appendChild(empty);
        return res.keys;
    }

    for (const k of res.keys) {
        let name = await decryptText(k.name, aesKey);
        if (name === '[Corrupted data]' || name === '[Corrupted data / invalid key]') name = 'Без названия';

        const div = document.createElement('div');
        div.className = 'note';

        const title = document.createElement('b');
        title.textContent = '🔑 ' + name;
        div.appendChild(title);

        const info = document.createElement('div');
        info.className = 'description';
        const added = String(k.date_created || '').slice(0, 16);
        const used = k.last_used ? String(k.last_used).slice(0, 16) : 'ещё не использовался';
        info.textContent = `Привязан: ${added}, последний вход: ${used}`;
        div.appendChild(info);

        const del = document.createElement('a');
        del.href = '#';
        del.className = 'action-link color-red';
        del.textContent = 'Отвязать';
        del.addEventListener('click', async (ev) => {
            ev.preventDefault();
            if (!confirm(`Отвязать ключ «${name}»?\n\nВойти этим ключом больше не получится (до повторной привязки)`)) return;
            const r = await sendRequest('fido_del', {fido_id: k.fido_id}, apiUrl, login, secretKey);
            if (r && r.ok === true) {
                updateElements([['fidoStatus', 'textContent', `Ключ «${name}» отвязан`]]);
                await fidoRenderList();
            } else {
                showError('Отвязка ключа', r);
            }
        });
        div.appendChild(del);
        box.appendChild(div);
    }
    return res.keys;
}

/**
 * Привязывает новый аппаратный ключ к текущему аккаунту.
 *
 * Шаги: создаём на ключе discoverable-регистрацию с PRF (первое касание), затем получаем
 * ответ PRF отдельным get() (второе касание) — именно тем же способом, что и при входе,
 * поэтому значение гарантированно совпадёт. Ответ PRF, который часть ключей умеет отдать
 * уже при создании, намеренно не используется: его совпадение с ответом при входе
 * не гарантируется всеми реализациями.
 *
 * @param {Event} [e]
 * @returns {Promise<void>}
 */
async function fidoAddKey(e) {
    if (e) e.preventDefault();
    if (!isLoggedIn || !login) {
        alert(messagePleaseLoginFirst);
        return;
    }
    if (!fidoIsSupported()) {
        alert('Ваш браузер не поддерживает WebAuthn');
        return;
    }

    // Резервные серверы перезаписываются синхронизацией с основного — привязка там пропадёт
    const serverOption = [...selectApiServer.options].find(o => o.value === apiUrl);
    if (serverOption && serverOption.getAttribute('data-type') !== 'master') {
        alert('Привязывать ключи можно только на основном сервере: резервные серверы получают их при синхронизации');
        return;
    }

    const status = (text) => updateElements([['fidoStatus', 'textContent', text]]);
    const btn = document.getElementById('doFidoAddBtn');

    // В «коробку» кладётся фраза из поля ввода. Убедимся, что это именно фраза текущего
    // аккаунта (поле могли изменить после входа), иначе ключ будет открывать чужой аккаунт.
    const passphrase = document.getElementById('passphrase').value;
    status('Проверка секретной фразы...');
    if (!passphrase || (await genKeys(passphrase))[0] !== login) {
        status('');
        alert('Фраза в поле ввода не совпадает с текущим аккаунтом. Выполните вход заново и повторите привязку');
        return;
    }

    let label = document.getElementById('fidoName').value.trim().slice(0, 60);
    if (!label) label = 'Ключ от ' + new Date().toLocaleDateString();

    // Уже привязанные ключи — чтобы браузер не дал привязать тот же ключ повторно
    status('Загрузка списка ключей...');
    const listRes = await sendRequest('fido_list', {}, apiUrl, login, secretKey);
    if (!listRes || listRes.ok !== true || !Array.isArray(listRes.keys)) {
        status('');
        showError('Ключи безопасности', listRes);
        return;
    }
    if (listRes.max && listRes.keys.length >= listRes.max) {
        status('');
        alert(`Достигнут предел: к аккаунту можно привязать не более ${listRes.max} ключей. Отвяжите ненужные`);
        return;
    }
    const excludeCredentials = [];
    for (const k of listRes.keys) {
        try {
            if (k.cred_id) excludeCredentials.push({type: 'public-key', id: base64ToArrayBuffer(k.cred_id)});
        } catch (err) { /* повреждённый cred_id просто пропускаем */ }
    }

    btn.disabled = true;
    try {
        // Шаг 1: регистрация на ключе
        status('Шаг 1 из 2: вставьте ключ, введите его PIN и коснитесь ключа...');
        let cred;
        try {
            cred = await navigator.credentials.create({
                publicKey: {
                    challenge: crypto.getRandomValues(new Uint8Array(32)),
                    rp: {name: 'SMemo Service', id: location.hostname},
                    user: {
                        id: crypto.getRandomValues(new Uint8Array(16)),
                        name: 'SMemo: ' + label,
                        displayName: 'SMemo: ' + label
                    },
                    pubKeyCredParams: [
                        {alg: -8, type: 'public-key'},   // EdDSA
                        {alg: -7, type: 'public-key'},   // ES256
                        {alg: -257, type: 'public-key'}, // RS256
                    ],
                    authenticatorSelection: {
                        authenticatorAttachment: 'cross-platform',
                        residentKey: 'required',
                        requireResidentKey: true,
                        userVerification: 'required'
                    },
                    hints: ['security-key'],
                    excludeCredentials,
                    attestation: 'none',
                    timeout: 120000,
                    extensions: {prf: {}}
                }
            });
        } catch (err) {
            console.warn('fidoAddKey create:', err.name, err.message);
            status('');
            alert(fidoErrorMessage(err));
            return;
        }

        const prfExt = cred.getClientExtensionResults().prf;
        if (!prfExt || prfExt.enabled === false) {
            status('');
            alert('Этот ключ или браузер не поддерживает расширение PRF (hmac-secret), привязка невозможна.\n\nНа ключе осталась неиспользуемая запись «SMemo» — её можно удалить в менеджере ключей (например, Yubico Authenticator)');
            return;
        }

        // Шаг 2: ответ PRF — тем же способом, что и при входе
        status('Шаг 2 из 2: подтвердите ещё раз (PIN и касание), чтобы получить ключ шифрования...');
        let prf;
        try {
            ({prf} = await fidoGetPrf(cred.rawId));
        } catch (err) {
            console.warn('fidoAddKey get:', err.name, err.message);
            status('');
            alert(fidoErrorMessage(err));
            return;
        }
        if (!prf) {
            status('');
            alert('Ключ не вернул ответ PRF, привязка невозможна');
            return;
        }

        status('Сохранение...');
        const {fidoId, wrapKey} = await fidoDeriveKeys(prf);
        const fidoBlob = await encryptText(passphrase, wrapKey);
        if (fidoBlob.length > 4096) {
            status('');
            alert('Секретная фраза слишком длинная для хранения на ключе');
            return;
        }
        const res = await sendRequest('fido_add', {
            fido_id: fidoId,
            fido_blob: fidoBlob,
            fido_cred: arrayBufferToBase64(cred.rawId),
            fido_name: await encryptText(label, aesKey)
        }, apiUrl, login, secretKey);

        if (res && res.ok === true) {
            document.getElementById('fidoName').value = '';
            status(`Ключ «${label}» привязан. Проверьте вход: «Logout», затем «Войти с ключом безопасности»`);
            await fidoRenderList();
        } else if (res && res.error === 'already_exists') {
            status('');
            alert('Этот ключ уже привязан');
        } else if (res && res.error === 'limit_exceeded') {
            status('');
            alert('Достигнут предел количества ключей для аккаунта');
        } else {
            status('');
            showError('Привязка ключа', res);
        }
    } finally {
        btn.disabled = false;
    }
}
