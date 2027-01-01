import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

ApplicationWindow {
    id: win
    width: 1120; height: 768
    minimumWidth: 930; minimumHeight: 640
    visible: !startHidden
    title: "NoVPN" + (version ? "   " + version : "")
    property bool dark: palette.window.hslLightness < .5
    readonly property color paper: dark ? "#1b2029" : "#ffffff"
    readonly property color side: dark ? "#161a22" : "#f4f6fa"
    readonly property color ink: dark ? "#edf3fb" : "#172336"
    readonly property color sub: dark ? "#a4b2c7" : "#586982"
    readonly property color line: dark ? "#303946" : "#dee6ef"
    readonly property color blue: dark ? "#87bcff" : "#155ac9"
    readonly property color tint: dark ? "#223958" : "#e3edff"
    readonly property color mint: dark ? "#62dcb7" : "#06765f"
    readonly property color sea: dark ? "#183832" : "#e2f6ef"
    readonly property color warning: dark ? "#ffd08b" : "#99520c"
    readonly property color sand: dark ? "#402d1b" : "#fff3de"
    color: paper
    readonly property bool english: !!backend && backend.english
    readonly property string numberLocale: english ? "en_US" : "ru_RU"

    // Translate only NoVPN's presentation fields, never a process name, path,
    // user profile, release note or value used to select a route.
    function caption(value) {
        if (!value) return ""
        return english ? backend.caption(String(value)) : value
    }
    function appTitle(item) {
        return english && item.englishTitle ? item.englishTitle : item.title
    }
    function liveTitle(item) {
        return item.role || item.torrent ? caption(item.title) : item.title
    }
    property int page: 0
    property var apps: []
    property bool byFile: false
    property var games: []
    // The local plan is cheap to inspect and intentionally has no network probes.
    property var joy: ({games:{}})
    property var joyChoices: ({})
    property var joyPreferences: ({})
    readonly property bool joyEnabled: joyPreferences.enabled === true
    readonly property bool joyOnPage: page===9 || page===10
    readonly property bool joyEditable: !!joyPreferences.revision && !busy && !tasks.joyPlan &&
                                         !tasks.connection && !tasks.compare && !pending && !dirty
    readonly property bool joyAutomatic: joy.automatic==="on" || joy.automatic==="degraded" || joy.automatic==="dns-down"
    property bool integratedBuild: false
    property bool installerWindow: false
    readonly property bool joyBackend: integratedBuild || joyAutomatic || joy.automatic==="waiting" || joy.automatic==="off" || joy.automatic==="error"
    readonly property bool joyUnavailable: integratedBuild && (!joy.automatic || ["absent","unsupported","error"].includes(joy.automatic))
    readonly property string joyHint: inSession && !joyEnabled ?
        win.caption("Выключено для следующего запуска. Текущий сеанс сохранит маршруты до выхода из Steam.") :
        inSession ? win.caption("Разделение активно. Изменения вступят в силу после выхода из Steam.") :
        joy.automatic==="unsupported" ? win.caption("Автоматическое разделение недоступно. Проверьте поддержку eBPF, BPF LSM и cgroup v2.") :
        joy.automatic==="dns-down" ? win.caption("DNS Steam недоступен. Запросы не уходят на другой сервер.") :
        joy.automatic==="degraded" ? win.caption("Один маршрут недоступен. Соединения не переключаются на другой маршрут.") :
        joy.automatic==="waiting" ? win.caption("Ждём VPN и прямой интерфейс. Настройка сохранена.") :
        joy.automatic==="error" ? win.caption("Не удалось проверить автообработчик. Обновите состояние.") :
        joyUnavailable ? win.caption("Нет связи со службой разделения Steam. Проверьте службы NoVPN.") :
        joy.automatic==="off" && joyEnabled ? win.caption("Правила сохранены, но отключены в системе. Выключите и заново включите разделение.") :
        joyAutomatic && joyEnabled ? win.caption("eBPF включён. Откройте Steam обычным способом. Для изменения маршрутов перезапустите клиент.") :
        joyBackend && !joyEnabled ? win.caption("Действуют обычные правила NoVPN. Текущие соединения сохранят свой маршрут.") :
        joyEnabled && joy.running ? win.caption("Настройка сохранена. Открытый Steam продолжит работать как раньше.") :
        joyEnabled ? win.caption("Автозапуск через eBPF недоступен. Запускайте Steam в разделе «Дополнительно → Разделение Steam».") :
        win.caption("Ярлыки и автозапуск Steam работают как раньше.")
    property var joyTest: ({})
    property var joyDownloads: ({})
    property bool downloadDetails: false
    property string choiceUntil: ""
    function showDownloadChoice(seconds) {
        downloadLifetime.stop()
        choiceUntil=""
        if (seconds > 0) {
            downloadLifetime.interval=seconds*1000
            choiceUntil=Qt.formatTime(new Date(Date.now()+downloadLifetime.interval), "hh:mm:ss")
            downloadLifetime.start()
        }
    }
    readonly property bool checkingDownloads: !!tasks.joyDownloads
    readonly property bool canCheckDownloads: integratedBuild && !installerWindow && !busy &&
        !pending && !dirty && !tasks.connection && !tasks.compare && !tasks.joyPlan
    function checkDownloads() {
        if (!canCheckDownloads) return
        joyDownloads=({})
        downloadDetails=false
        send("joyDownloads", {confirmed:true})
    }
    Timer {
        id: downloadLifetime
        interval: 600000
        onTriggered: {
            win.choiceUntil=""
            if (win.joyDownloads.state==="saved")
                win.joyDownloads=Object.assign({},win.joyDownloads,{state:"expired"})
        }
    }
    function downloadMessage() {
        const d=joyDownloads
        if (checkingDownloads) return win.caption("Ищем серверы и проверяем прямое подключение по HTTPS. Файлы игр не скачиваются.")
        if (d.error) return win.caption(d.error)
        if (d.state==="reset") return win.caption("Для новых подключений восстановлен порядок адресов DNS. Текущие загрузки продолжатся.")
        if (!d.time && choiceUntil) return win.caption("Действует выбор адресов по предыдущей проверке. Подробности не сохраняются после закрытия окна.")
        if (!d.time) return win.caption("Проверка необязательна. Если в журнале нет серверов, NoVPN получит список у Valve через VPN. Без VPN и истории проверит два примера. Серверы загрузки увидят ваш обычный IP. Приоритет действует до 10 минут.")
        if (d.state==="expired") return win.caption("Срок приоритета истёк. Чтобы обновить данные, запустите проверку ещё раз.")
        if (d.state==="changed") return win.caption("Сеть изменилась. Повторите проверку, чтобы выбрать адреса для этой сети.")
        if (d.state==="offline") return win.caption("Проверено без VPN с DNS по TLS. Для выбора адресов подключите VPN и повторите проверку.")
        if (d.state==="unsaved") return win.caption("Приоритет не сохранён. Проверьте службу разделения Steam и повторите проверку.")
        if (!d.available) return win.caption("Доступность не подтверждена. Сохраняется обычный порядок адресов Steam.")
        if (d.passed > d.available) return win.caption("Если выбранный IP исчезнет из DNS, NoVPN попробует следующий проверенный адрес того же сервера. Текущие загрузки сохранят свой маршрут.")
        return win.caption("NoVPN выбрал первый доступный адрес каждого сервера в порядке DNS. Текущие загрузки сохранят свой маршрут.")
    }
    property string joyError: ""
    property string joyStatsTime: ""
    property bool joyQueued: false
    property int joyLimit: 12
    property bool joyDetails: false
    readonly property bool inSession: !!joy.active
    readonly property int joyCount: Object.keys(joyChoices).length
    readonly property bool joyWorking: checkingDownloads || !!(tasks.joyCheck || tasks.joyStart || tasks.joySet || tasks.joyForget)
    readonly property bool joyReady: !!joy.stamp && !busy && !tasks.joyPlan && !joyQueued &&
                                     !pending && !dirty && !tasks.connection && !tasks.compare
    readonly property var joyTitles: games.filter(g=>g.available && /^[1-9][0-9]{0,9}$/.test(g.key) && Number(g.key)<=4294967295)
    readonly property var joyGames: {
        const query = joySearch.text.trim().toLowerCase()
        return joyTitles.filter(g=>!query || g.title.toLowerCase().includes(query) || g.key.includes(query))
                        .sort((a,b)=>a.title.localeCompare(b.title))
    }
    readonly property var joyModes: ["","auto","direct","vpn"]
    readonly property var joyMenu: [win.caption("По умолчанию"),win.caption("Авто"),win.caption("Напрямую"),win.caption("Через VPN")]
    readonly property var joyMeter: inSession && trafficView===9 ?
        meter.items.filter(m=>m.unit===joy.unit && !!m.role) : []
    readonly property var joyProtection: inSession ?
        (joyMeter.find(m=>m.role==="client")?.protection || null) :
        (joyAutomatic && joyEnabled ? joy.protection || null : null)
    readonly property var joyPinned: {
        const byId={}
        for (const group of joyMeter) {
            for (const key of (group.liveGames || []))
                byId[key] = byId[key] ? "error" : group.role
        }
        return byId
    }
    readonly property var joyDecisions: {
        const byId={}
        for (const group of joyMeter)
            Object.assign(byId,group.decisions || {})
        return byId
    }
    readonly property bool directTested: joyProof("direct") &&
            !!(joyTest.attempts || []).find(a=>a.key.startsWith("cdn") && /^2[0-9]{2}$/.test(a.code))
    readonly property bool storeTested: joyProof("vpn") &&
            !!(joyTest.attempts || []).find(a=>a.key==="store" && /^[23][0-9]{2}$/.test(a.code))
    readonly property bool dnsTested: joyProof("dns")
    readonly property bool joyAll: !!joyTest.online && directTested && storeTested && dnsTested
    function joyProof(path) {
        const p=joyTest.paths && joyTest.paths[path]
        return !!p && p.rx>0 && p.tx>0
    }
    function joySync() {
        if (installerWindow || (page!==9 && page!==10)) return
        if (tasks.joyPlan || joyWorking) { joyQueued=true; return }
        joyQueued=false
        send("joyPlan")
    }
    function joySave(change) {
        if (!joyEditable) return
        joyError=""
        send("joySet",Object.assign({revision:joyPreferences.revision},change))
    }
    function joyChange(key,index) {
        if (!joyEditable || !joyEnabled || inSession || !joy.games[key] || joy.games[key].locked) return
        joySave({target:"game", key:key, value:joyModes[index] || "default"})
    }
    function joyReceive(data) {
        if (joyQueued && joyOnPage) { joySync(); return }
        joyStatsTime=data.protection ? Qt.formatTime(new Date(), "hh:mm:ss") : ""
        joyPreferences=data.preferences || {}
        if (data.error) {
            showDownloadChoice(0)
            joyDownloads=({}); downloadDetails=false
            joy={games:{}}; joyError=data.error; joyTest=({}); return
        }
        const networkChanged=joy.vpn!==data.vpn || joy.wan!==data.wan ||
            (joy.generation || []).join(",")!==(data.generation || []).join(",")
        showDownloadChoice(data.downloadTtl || 0)
        if (networkChanged && joyDownloads.time) {
            joyDownloads=Object.assign({},joyDownloads,{state:"changed"})
        } else if (!choiceUntil && joyDownloads.state==="saved") {
            joyDownloads=Object.assign({},joyDownloads,{state:"expired"})
        }
        if (networkChanged || !!joy.active!==!!data.active) joyTest=({})
        joy=data
        const choices={}
        for (const g of joyTitles) {
            const row=data.games[g.key]
            if (row && !row.locked && row.requested) choices[g.key]=row.requested
        }
        joyChoices=choices
    }
    function joyApprove(start) {
        if (!joyReady || !joyEnabled || (start ? !joy.canStart : !joy.canTest)) return
        joyPrompt.launch=start
        joyPrompt.request={stamp:joy.stamp, confirmed:true}
        joyPrompt.open()
    }
    function joyPath(mode) {
        if (mode==="vpn") return win.caption("Через VPN")
        if (mode==="direct") return win.caption("Напрямую")
        if (mode==="auto") return win.caption("Игровой UDP напрямую")
        return win.caption("Неизвестно")
    }
    function joyRule(row,pin,decision) {
        if (pin==="error") return win.caption("Конфликт активных групп")
        if (pin && decision==="via") return win.caption("Сейчас · Через VPN по правилу ViaVPN")
        if (pin && decision==="vpn-preflight") return win.caption("Сейчас · Через VPN после сбоя прямого пути")
        if (pin && decision==="unconfirmed") return win.caption("Проверка не прошла · ")+joyPath(pin)
        if (pin) return win.caption("Сейчас · ")+joyPath(pin)
        if (!row) return tasks.joyPlan ? win.caption("Проверка правил…") : win.caption("Нет данных о маршруте")
        if (row.mode==="error") return win.caption("Повреждено правило NoVPN")
        if (row.locked) return win.caption("Через VPN · обязательное правило NoVPN")
        if (row.mode==="auto") return win.caption("Игровой UDP напрямую · остальное через VPN")
        if (row.automatic) return (row.why==="Blizzard/Overwatch" ? "Blizzard" : row.why)+win.caption(" · напрямую")
        return joyPath(row.mode)+(row.source==="novpn" ? win.caption(" · правило NoVPN") : win.caption(" · сохранено"))
    }
    function joyStatus() {
        if (tasks.joyStart) return win.caption("Запускаем Steam…")
        if (tasks.joyCheck) return win.caption("Проверяем соединения…")
        if (inSession) return joy.recorded ? win.caption("Сеанс запущен") : win.caption("Запуск сеанса…")
        if (joy.automatic==="unsupported") return win.caption("Недоступен eBPF · проверьте BPF LSM")
        if (joyUnavailable) return win.caption("Автоматический запуск недоступен")
        if (joy.automatic==="dns-down") return win.caption("DNS Steam недоступен")
        if (joy.automatic==="degraded") return win.caption("Часть маршрутов недоступна")
        if (joy.automatic==="waiting") return win.caption("Ожидание сети")
        if (joyAutomatic) return joy.running ? win.caption("eBPF для новых запусков") : win.caption("Автоматически · eBPF")
        if (joy.running) return win.caption("Steam уже открыт")
        if (joyTest.time && !joyTest.online && joy.canStart) return win.caption("Проверьте вход в Steam")
        if (joy.canStart) return win.caption("Готов к запуску")
        return tasks.joyPlan ? win.caption("Читаем правила…") : win.caption("Запуск недоступен")
    }
    function probeText(a) {
        const codes={"timeout":win.caption("Истекло время"),"transport":win.caption("Нет связи"),"dns":win.caption("Ошибка DNS"),
                     "tls-verification":win.caption("Сертификат не подтверждён"),"protocol":win.caption("Ошибка протокола")}
        return (codes[a.code] || (a.code==="101" ? "WebSocket 101" : "HTTP "+a.code.replace("http-","")))+" · "+ms(a.ms)
    }
    function probeName(k) {
        return ({cm1:win.caption("Вход"),cm2:win.caption("Резервный вход"),store:win.caption("Магазин"),cdn1:win.caption("Загрузка"),cdn2:win.caption("Резерв загрузки"),
                 "cdn1-retry":win.caption("Повтор загрузки")})[k]
    }
    function probeBytes(which) {
        const p=joyTest.paths && joyTest.paths[which]
        return !p ? win.caption("Нет данных") : "↓ "+p.rx.toLocaleString(Qt.locale(win.numberLocale),"f",0)+win.caption(" Б   ↑ ")+p.tx.toLocaleString(Qt.locale(win.numberLocale),"f",0)+win.caption(" Б")
    }
    Confirm {
        id: joyPrompt; objectName: "joyPrompt"
        property bool launch: false
        property var request: ({})
        title: launch ? win.caption("Запустить Steam с разделением?") : win.caption("Проверить связь со Steam?")
        action: launch ? win.caption("Запустить") : win.caption("Проверить")
        description: launch ?
            win.caption("Клиент и DNS пойдут через VPN, распознанные загрузки Steam — напрямую. Сохранено правил для игр — ")+joyCount+win.caption(".\n\nПеред запуском открывается соединение со Steam. Для игр в режиме «Авто» возможны проверки UDP через Cloudflare и HTTPS для Rockstar или Blizzard. Если туннель или адаптер пропадут, сеанс завершится вместе с играми.\n\nОкно NoVPN после запуска можно закрыть.") :
            win.caption("В отдельной сети проверим сервер входа и магазин через VPN, узлы загрузки — напрямую. DNS пройдёт через VPN.\n\nИспользуются WebSocket и HTTPS без входа в аккаунт и скачивания игр. Открытый Steam продолжит работать в своём режиме.")
        onAccepted: {
            joyError=""; joyTest=({}); joyDetails=false
            send(launch ? "joyStart" : "joyCheck",request)
        }
    }

    property var categories: []
    property string category: ""
    property string strictProblem: ""
    property bool nativeRules: false
    property string routeWarning: ""
    property bool shortcutChecked: false
    property bool autoReview: false
    function offerShortcuts() {
        if (shortcutChecked || !foreground || !nativeRules || !installed || !byFile ||
            core!==version || busy || !!routeWarning || pending || dirty) return
        shortcutChecked=true
        autoReview=true
        send("shortcutPreview",{automatic:true})
    }
    onForegroundChanged: if (foreground) Qt.callLater(offerShortcuts)
    function ruleSource(item) {
        if (item.backend==="file") return win.caption("По файлу")
        if (item.backend==="manual") return item.routeReason==="via" ? win.caption("ViaVPN · по файлу") : win.caption("Отдельное правило")
        if (item.backend==="shortcut") return win.caption("Через ярлык")
        if (item.backend==="offline") return win.caption("Служба недоступна")
        if (item.backend==="conflict") return win.caption("Проверьте правило")
        return ""
    }
    readonly property var members: category ? apps.filter(a=>a.category===category) : []
    readonly property bool torrents: category==="torrents"
    readonly property bool vpnClients: category==="vpn"
    readonly property bool strictReady: installed && strictProblem===""
    readonly property int protectedCount: members.filter(a=>a.strict && mode(a)===3).length
    readonly property bool enablingStrict: modified.some(a=>mode(a)===3)
    readonly property bool disablingStrict: modified.some(a=>a.mode===3 && mode(a)!==3)
    function routeValues(item) {
        if (page===1) return [0,1,2]
        let active=mode(item)
        if (["manual","conflict","offline"].includes(item.backend)) return [active]
        if (item.category==="vpn") return active ? [0,active] : [0]
        if (item.category==="torrents") {
            let options=[0]
            if (active===1 || active===2) options.push(active)
            if ((item.strict && strictReady) || active===3) options.push(3)
            return options
        }
        return advanced || active===2 ? [0,1,2] : [0,1]
    }
    function selectGroup(value) {
        send("group",{key:category,mode:value})
    }
    property var net: ({rows:[], state:win.caption("Проверка…"), iface:"…", good:false})
    property var config: ({interfaces:[], domains:"", iface:"", auto:true, records:[]})
    property var changes: ({})
    property int count: Object.keys(changes).length
    property bool pending: count > 0 || restoring
    property bool restoring: false
    property string stageName: ""
    property var skipped: []
    property bool installed: true
    property bool support: true
    property bool advanced: false
    property string version: ""
    property string core: ""
    property var prefs: ({})
    property var profiles: []
    property var copies: []
    property var entries: []
    property var systemLog: []
    property bool systemEvents: false
    property var release: ({})
    property var savedZip: ({})
    property bool signatureOk: false
    readonly property bool checking: !!(tasks.release || tasks.periodic)
    readonly property bool updateBusy: checking || !!tasks.download || !!tasks.signature || busy
    property bool localInstaller: false
    property var meter: ({items:[],history:[],source:"",rx:"—",tx:"—"})
    readonly property bool foreground: visible && visibility!==Window.Minimized
    readonly property int trafficView: !foreground ? 0 : page===2 ? 2 : page===9 && inSession ? 9 : 0
    readonly property bool collectTraffic: trafficView!==0
    function requestMeter() { send("meter",{active:collectTraffic,session:trafficView===9}) }
    property bool launchView: false
    property bool browserView: false
    property var browserRows: []
    property bool browserUnavailable: false
    readonly property int browserIssues: browserRows.filter(row=>row.warning || row.tunnel).length
    readonly property var browserProblem: browserRows.find(row=>row.warning || row.tunnel)
    readonly property bool showProblem: !!browserProblem && !browserView && !note && !pending && !busy && prefs.browserAlerts!==false
    property var launches: []
    property string launchStamp: ""
    readonly property bool observing: meter.observer==="events" || meter.observer==="poll"
    property var details: []
    property var compared: ({})
    property var audit: ({})
    property var review: ({})
    property var removedResult: ({})
    property string serviceError: ""
    readonly property color danger: dark ? "#ff9ea9" : "#b22e42"
    readonly property bool serviceReady: !updateBusy && !pending && !dirty && !tasks.connection && !tasks.compare && !tasks.removalPlan && !tasks.integrity
    property var connection: ({})
    property var privacyResult: ({})
    property var splitResult: ({})
    property bool splitPending: false
    property bool splitChanged: false
    property bool privacyPending: false
    property bool privacyChanged: false
    property bool adapterDnsTls: false
    readonly property string dnsReserveHint: config.securityDnsFallback ?
        win.caption("Если 1.1.1.1 и 1.0.0.1 недоступны, NoVPN попробует 1.1.1.2 и 1.0.0.2 с фильтром вредоносных сайтов и фишинга.") : ""
    readonly property string directDnsProvider: (net.dnsTls || config.adapterDnsTls || config.dnsTls) ?
        win.caption("Cloudflare по TLS") : win.caption("1.1.1.1 и 1.0.0.1")
    property bool adapterDnsEdited: false
    property bool happDns: false
    property string happDirect: ""
    property string happNote: ""
    readonly property bool happEdited: happDns!==!!config.happDns || happDirect!==(config.happDirect || "")
    readonly property bool autoDns: adapterDnsTls && !happDns
    readonly property bool canEditDns: advanced && !!config.canAdapterDns && (!config.dnsNeedsMark || !!config.adapterDnsTls) &&
                                       !busy && !tasks.connection && !tasks.happImport
    readonly property int happCount: (happDirect.match(/[^,\s]+/g) || []).length
    readonly property string happState: net.happDns && net.happState ? net.happState : (config.happState || "unknown")
    readonly property bool legacyDns: !!config.dnsTls && !config.adapterDnsTls
    function editDns() {
        // The first deliberate change replaces the old app-only preference.
        adapterDnsEdited = adapterDnsTls !== !!config.adapterDnsTls || legacyDns
        dirty = adapterDnsEdited || happEdited || autoIface!==config.auto ||
            (!autoIface && iface!==config.iface) || domainList!==config.domains
    }
    readonly property var privacy: privacyResult.privacy || ({})
    readonly property string privacyDns: ({
        "dot-replied":win.caption("Получен ответ по TLS"),
        "dot-failed":win.caption("Защищённый DNS не ответил"),
        "plain-replied":win.caption("Открытый DNS"),
        "plain-failed":win.caption("Обычный DNS не ответил")
    })[privacy.dns] || win.caption("Нет подтверждения")
    property string testKey: ""
    property var lastTest: ({})
    function currentTest(req) {
        return req.key===testKey && req.mode===testMode.currentIndex &&
            req.profile===testServices[profileChoice.currentIndex] &&
            (req.profile!=="host" || req.host===testHost.text.trim()) && (!testKey || !!testEntry)
    }
    readonly property bool canCompareSite: connection.canCompareGet===true &&
        connection.profile==="host" && lastTest.profile==="host" && currentTest(lastTest)
    readonly property var testApps: apps.filter(a=>a.category!=="vpn" && !["conflict","offline"].includes(a.backend))
    readonly property var testEntry: testApps.find(a=>a.key===testKey)
    readonly property var testModes: modeNames.concat([win.caption("ViaVPN · нужен туннель")])
    readonly property var testServices: ["steam","battle","rockstar","models","host"]
    readonly property var testNames: ["Steam","Battle.net","Rockstar Social Club","Hugging Face",win.caption("Другой сайт")]
    readonly property var testHosts: [win.caption("store.steampowered.com, узлы steamserver.net и steamcontent.com"),
        "account.battle.net","socialclub.rockstargames.com","huggingface.co",""]
    function openTest(key) {
        page=3; checksPage.currentIndex=3
        if (!tasks.connection) chooseTest(key)
    }
    function chooseTest(key) {
        testKey=key || ""
        connection=({})
        let a=testEntry
        let label=(testKey+" "+(a?.title || "")).toLowerCase()
        let service=!a || testKey==="steam.desktop" ? 0 :
            label.includes("battle.net") ? 1 : label.includes("rockstar") ? 2 :
            /lm[ ._-]*studio/.test(label) ? 3 : 4
        profileChoice.currentIndex=service
        testHost.clear()
    }
    function ms(value) { return value===null || value===undefined ? "—" : (value<1 ? "<1" : value)+win.caption(" мс") }
    function resultColor(value) {
        return value==="ok" ? mint : value==="warning" ? warning : dark ? "#ff9ea9" : "#b22e42"
    }
    property string routeLabel: ""
    property string scope: ""
    property var tasks: ({})
    readonly property bool busy: joyWorking || !!(tasks.apply || tasks.configure || tasks.install || tasks.updatePlan ||
        tasks.maintenance || tasks.shortcutPreview || tasks.shortcutDecision)
    property bool waitingForApps: false
    property var updateTarget: ({})
    function requestInstall(request) {
        updateTarget=request
        if (prefs.closeOnUpdate===true && !!core) send("updatePlan",request)
        else if (request.local) localSetup.open()
        else { install.requested=request; install.open() }
    }
    readonly property bool rulePage: page < 2
    property bool onlyRules: false
    property string note: ""
    property bool error: false
    property bool dirty: false
    property bool autoIface: true
    property string iface: ""
    property string domainList: ""
    property bool loadingDraft: false
    readonly property var names: [win.caption("Приложения"), win.caption("Игры Steam"), win.caption("Активность"), win.caption("Диагностика"), win.caption("Настройки"), win.caption("Профили"), win.caption("Журнал"), win.caption("Обновления"), win.caption("Обслуживание"), win.caption("Разделение Steam"), win.caption("Дополнительно")]
    readonly property var hints: [
        win.caption("Выберите категорию или настройте приложения по отдельности. Правила действуют при следующем запуске."),
        win.caption("Индивидуальные правила игр. Параметры запуска в Steam имеют приоритет."),
        win.caption("Скорость соединений по группам процессов NoVPN и Steam."),
        win.caption("Маршруты, серверы DNS и состояние служб."),
        win.caption("Сетевой адаптер и исключения для доменов."),
        win.caption("Наборы правил для работы и игр, перенос и восстановление настроек."),
        win.caption("События NoVPN на этом компьютере."),
        win.caption("Перед установкой NoVPN проверяет подпись издателя."),
        win.caption("Проверка целостности, восстановление и удаление программы."),
        joyHint,
        win.caption("Маршруты Steam и поведение приложений при обновлении NoVPN.")
    ]
    readonly property var symbols: ["M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
        "M7 6h10q3 0 4 6l1 5q0 5-5 0l-2-2H9l-2 2q-5 5-5 0l1-5q1-6 4-6z M6 10v4m-2-2h4m7-1h.1m3 2h.1",
        "M2 12h5l3-9 4 18 3-9h5",
        "M12 3a9 9 0 1 1-9 9 9 9 0 0 1 9-9 M12 12l5-4 M5 12h1m12 0h1M12 5v1",
        "M9 2h6v6H9z M3 16h6v6H3z M15 16h6v6h-6z M12 8v4M6 16v-4h12v4",
        "M3 6h4m4 0h10M3 12h10m4 0h4M3 18h6m4 0h8M7 4h4v4H7zM13 10h4v4h-4zM9 16h4v4H9z",
        "M5 3h14v18H5z M9 8h6m-6 4h6m-6 4h4",
        "M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5",
        "M14 4a6 6 0 0 0-5 8L3 18l3 3 6-6a6 6 0 0 0 8-7l-4 4-4-4 4-4z",
        "M3 12h3q4 0 6-4t6-4h3m-4-3 4 3-4 4M6 12q4 0 6 4t6 4h3m-4-4 4 4-4 3",
        "M3 6h12m4 0h2M3 12h3m4 0h11M3 18h10m4 0h4M15 4h4v4h-4zM6 10h4v4H6zM13 16h4v4h-4z"]
    readonly property string reloadIcon: "M20 11a8 8 0 1 0-2 7M20 4v7h-7"
    readonly property string plus: "M12 4v16 M4 12h16"
    readonly property string cross: "M6 6l12 12 M6 18 18 6"
    readonly property var modeNames: [win.caption("Как в системе"),win.caption("Напрямую"),win.caption("Прямой · DNS системы"),win.caption("Только напрямую")]
    readonly property var gameModes: [win.caption("По умолчанию"),win.caption("Напрямую"),win.caption("Как в системе")]
    function svg(path, stroke) {
        return "data:image/svg+xml,"+encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path d="'+path+'" stroke="'+stroke+'" fill="none" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"/></svg>')
    }
    function send(kind,args) { backend.request(kind, args || {}) }
    function mode(item) { return changes[item.key] ?? item.mode }
    function label(key, value) { return (key.endsWith(".desktop") ? modeNames : gameModes)[value] }
    function change(item, value) {
        if (value === 2 && item.key.endsWith(".desktop") && !advanced) {
            announce(win.caption("Для системного DNS при прямом запуске обновите службы через NoVPN-Linux.sh."),true)
            return
        }
        let c = Object.assign({}, changes)
        if (value === item.mode) delete c[item.key]
        else c[item.key] = value
        changes = c
        note = ""
    }
    function clearPending() {
        changes = ({}); stageName = ""; skipped = []; restoring = false; note = ""
        send("cancel")
    }
    function refresh() {
        if (busy) return
        send(pending ? "refresh" : "scan")
        if (collectTraffic) requestMeter()
        if (page === 3) send("advanced")
        if (page === 6) send("journal")
    }
    function announce(message, failed) {
        note = message; error = failed || false
        if (!failed) dismiss.restart()
        else dismiss.stop()
    }
    function setDraft(data,changed) {
        loadingDraft = true
        autoIface = data.auto
        adapterDnsTls = data.adapterDnsTls===undefined ? !!config.adapterDnsTls : !!data.adapterDnsTls
        // Restoring an older backup must not turn off current split protection.
        if (data.happDns===undefined && config.happDns) adapterDnsTls=true
        adapterDnsEdited = adapterDnsTls !== !!config.adapterDnsTls
        happDns = data.happDns===undefined ? !!config.happDns : !!data.happDns
        happDirect = (data.happDirect===undefined ? config.happDirect : data.happDirect) || ""
        happInput.text = happDirect
        happNote = ""
        iface = data.iface
        domainList = data.domains
        domainInput.text = domainList
        loadingDraft = false
        dirty = changed || happEdited
    }
    property bool steamDirect: apps.some(a => a.key === "steam.desktop" && mode(a) > 0)
    property var rows: {
        let q = search.text.trim().toLowerCase()
        let all = page === 0 ? apps : games
        return all.filter(a => (page!==0 || !category || a.category===category) && (!onlyRules || (page===0 ? mode(a)>0 || a.backend==="manual" : mode(a)!==0))
                          && (win.appTitle(a)+" "+a.detail+" "+win.caption(a.categoryTitle)).toLowerCase().includes(q))
    }
    property var modified: apps.concat(games).filter(a => changes[a.key] !== undefined)
    property var graph: meter.items.find(item => item.scope === scope) || meter
    onPageChanged: {
        if (page!==2) { launchView=false; browserView=false }
        if (page===9 || page===10) { joyError=""; joySync() }
        search.text = ""; onlyRules = false
        if (page===8) { keepData.checked=true; servicePage.contentItem.contentY=0 }
        if (page === 3) { send("refresh"); send("advanced") }
        if (page === 4 && !dirty) send("refresh")
        if (page === 6) send("journal")
        list.positionViewAtBeginning()
    }
    onTrafficViewChanged: requestMeter()
    function requestExit(discardChanges) {
        if (tasks.download) {
            win.showNormal()
            win.raise()
            win.requestActivate()
            announce(win.caption("Дождитесь завершения загрузки ZIP."),true)
            return false
        }
        if (busy || (!discardChanges && (pending || dirty))) {
            win.showNormal()
            win.raise()
            win.requestActivate()
            if (busy) announce(joyWorking ? win.caption("Дождитесь окончания операции Steam.") : win.caption("Дождитесь сохранения изменений."),true)
            else if (!discard.visible) discard.open()
            return false
        }
        send("exit")
        return true
    }
    onClosing: function(event) { event.accepted = requestExit(false) }
    Component.onCompleted: refresh()
    Timer { id: dismiss; interval: 8000; onTriggered: note = "" }
    Timer { interval: 1000; repeat: true; running: win.collectTraffic; onTriggered: requestMeter() }
    Timer { interval: 45000; repeat: true; running: win.foreground; onTriggered: send("refresh") }
    Shortcut { sequence: "Ctrl+F"; enabled: rulePage; onActivated: search.forceActiveFocus() }
    Shortcut { sequence: "Ctrl+F"; enabled: page===9; onActivated: joySearch.forceActiveFocus() }
    Shortcut { sequence: "F5"; onActivated: refresh() }
    Shortcut { sequence: "Ctrl+S"; enabled: pending && !busy; onActivated: confirm.open() }
    Connections {
        target: backend
        function onCloseRequested() { win.requestExit(false) }
        function onJob(kind,started) {
            if (kind==="install") waitingForApps=false
            if (started && (kind==="signature" || kind==="install" || kind==="release")) signatureOk=false
            let jobs=Object.assign({},tasks); jobs[kind]=started; tasks=jobs
        }
        function onDelivered(kind,data) {
            switch(kind) {
                case "joyPlan": joyReceive(data); break
                case "joySet":
                    joyError=data.error || ""
                    if (data.preferences) {
                        if (joyEnabled!==data.preferences.enabled) { joyTest=({}); joyDetails=false }
                        joyPreferences=data.preferences
                    }
                    if (data.error) announce(data.error,true)
                    else if (!joyOnPage) announce(win.caption("Настройки Steam сохранены."),false)
                    joySync()
                    break
                case "joyDownloads":
                    joyDownloads=data.error ? data : Object.assign({},data,{time:Qt.formatTime(new Date(),"hh:mm:ss")})
                    downloadDetails=!data.error && !data.available
                    if (!data.error) showDownloadChoice(data.state==="saved" ? 600 : 0)
                    if (page!==9) announce(data.error || win.caption("Проверка серверов загрузки завершена. Результаты в разделе «Разделение Steam»."),!!data.error)
                    if ((data.error || joyQueued) && joyOnPage) joySync()
                    break
                case "joyForget":
                    if (data.error || !data.cleared) announce(data.error || win.caption("Не удалось сбросить выбор адресов."),true)
                    else {
                        showDownloadChoice(0)
                        joyDownloads=Object.assign({},joyDownloads,{state:"reset"})
                    }
                    if (joyQueued && joyOnPage) joySync()
                    break
                case "joyCheck":
                    joyError=data.error || ""
                    if (!data.error) joyTest=Object.assign({},data,{time:Qt.formatTime(new Date(),"hh:mm:ss")})
                    if (page!==9) announce(data.error || win.caption("Проверка Steam завершена. Результаты в разделе «Дополнительно → Разделение Steam»."),!!data.error)
                    joySync()
                    break
                case "joyStart":
                    joyError=data.error || ""
                    if (page!==9) announce(data.error || win.caption("Запуск Steam подтверждён."),!!data.error)
                    joySync()
                    break
                case "joyChanged": joySync(); break
                case "updatePlan":
                    if (data.error) announce(data.error,true)
                    else { exitList.snapshot=data; exitList.open() }
                    break
                case "waitingForApps": waitingForApps=true; break
                case "appsClosed": waitingForApps=false; break
                case "removalPlan":
                    if (data.error) { serviceError=data.error; servicePage.contentItem.contentY=0 }
                    else if (page===8) { review=data; removalPrompt.open() }
                    break
                case "integrity":
                case "maintenance":
                    if (data.removed) { removedResult=data; break }
                    audit=data; serviceError=data.error || ""
                    servicePage.contentItem.contentY=0
                    if (page!==8) announce(serviceError || win.caption("Проверка файлов завершена."),!!serviceError)
                    break
                case "installation":
                    if (core!==data.core) audit=({})
                    core = data.core; installed = data.installed; localInstaller = data.localInstaller
                    if (!localInstaller && localSetup.visible) localSetup.close()
                    break
                case "list":
                    apps = data.apps; games = data.games
                    integratedBuild = !!data.integratedBuild
                    installerWindow = !!data.installerWindow
                    byFile = !!data.executableRules
                    nativeRules = !!data.nativeRules
                    routeWarning = data.routeWarning || ""
                    if (page===9 || page===10) { joyError=""; joySync() }
                    categories = data.categories || []
                    strictProblem = data.strictProblem || ""
                    if (!categories.some(group=>group.key===category)) category=""
                    support = data.steam; advanced = data.advanced; prefs = data.prefs
                    version = data.version
                    if (nativeRules) Qt.callLater(offerShortcuts)
                    break
                case "shortcutPreview":
                    if (data.token) {
                        shortcutOffer.plan=data
                        shortcutOffer.open()
                    } else if (!autoReview) {
                        fileRules.failed=!!data.error
                        fileRules.status=data.error || (data.skipped ?
                            win.caption("Нет ярлыков для безопасного переноса. Пропущено — ")+data.skipped+"." :
                            win.caption("Ярлыки уже в исходном состоянии."))
                    }
                    autoReview=false
                    break
                case "shortcutDecision": {
                    if (data.declined) break
                    let result=data.error || win.caption("Перенесено приложений — ")+data.migrated+win.caption(". Перезапустите их, чтобы применить правила.")
                    if (fileRules.visible) {
                        fileRules.failed=!!data.error
                        fileRules.status=result
                        if (!data.error) send("fileRules",{action:"list"})
                    } else announce(result,!!data.error)
                    break
                }
                case "fileRules": fileRules.updateRules(data); break
                case "pickedFile": fileRules.chooseFile(data.path); break
                case "network":
                    if (net.happDns!==data.happDns || net.happState!==data.happState || net.iface!==data.iface || net.dnsTls!==data.dnsTls || net.adapterDnsTls!==data.adapterDnsTls || net.dnsOk!==data.dnsOk ||
                        net.direct!==data.direct || net.regular!==data.regular) {
                        privacyResult=({})
                        if (privacyPending) privacyChanged=true
                        splitResult=({})
                        if (splitPending) splitChanged=true
                    }
                    net = data
                    break
                case "connection":
                    if (splitPending) {
                        splitResult=splitChanged ? {error:win.caption("Маршрут изменился. Запустите сравнение заново.")} : data
                        splitPending=false
                    } else if (privacyPending) {
                        privacyResult=privacyChanged ? {error:win.caption("За время проверки сеть изменилась. Повторите проверку.")} : data
                        privacyPending=false
                    } else { connection=data; expandedTests.checked=false }
                    break
                case "settings":
                    let keepHapp = happEdited || adapterDnsEdited
                    config = data
                    if (!dirty) setDraft(data,false)
                    else if (!keepHapp) {
                        loadingDraft=true
                        adapterDnsTls=!!config.adapterDnsTls
                        happDns=!!config.happDns
                        happDirect=config.happDirect || ""
                        happInput.text=happDirect
                        loadingDraft=false
                    }
                    break
                case "happImport":
                    if (happDns && config.canHappDns && !tasks.configure) {
                        happInput.text=data.rules
                        happNote=win.caption("Список обновлён из Happ. ")+(data.hasIp ? win.caption("Правила по IP пропущены.") : "")
                        editDns()
                    }
                    break
                case "draft": setDraft(data,(data.adapterDnsTls!==undefined && (data.happDns!==undefined || !config.happDns) && data.adapterDnsTls!==!!config.adapterDnsTls) ||
                    data.auto!==config.auto || (!data.auto && data.iface!==config.iface) || data.domains!==config.domains); break
                case "configure": dirty=false; adapterDnsEdited=false; privacyResult=({}); splitResult=({}); connection=({}); break
                case "advanced": details=data.rows; break
                case "route": routeLabel=data.result; break
                case "compare": compared=data; break
                case "meter": {
                    meter=data
                    let next=JSON.stringify(data.launches || [])
                    if (next!==launchStamp) { launches=data.launches || []; launchStamp=next }
                    if (scope && !meter.items.some(i=>i.scope===scope)) scope=""
                    break
                }
                case "prefs": prefs=data.prefs; break
                case "browsers": browserRows=data.rows; browserUnavailable=!!data.unavailable; break
                case "release":
                    signatureOk=false
                    if (release.revision!==data.revision || release.releaseId!==data.releaseId ||
                        release.tag!==data.tag || !data.newer || !data.archive ||
                        !release.archive || release.archive.digest!==data.archive.digest) savedZip=({})
                    if (!data.newer && install.visible) install.close()
                    release=data
                    break
                case "download":
                    savedZip=data
                    if (page!==7) announce(win.caption("ZIP проверен и сохранён в папке загрузок."),false)
                    break
                case "signature":
                    signatureOk=!!release.canVerify && release.tag===data.tag && release.revision===data.revision
                    break
                case "install": release=({}); savedZip=({}); signatureOk=false; break
                case "library": profiles=data.profiles; copies=data.backups; break
                case "journal": systemLog=data.rows; entries=data.events; break
                case "group": {
                    let updated=Object.assign({},changes)
                    for (let app of apps) {
                        let value=data.choices[app.key]
                        if (value===undefined) continue
                        if (value===app.mode) delete updated[app.key]
                        else updated[app.key]=value
                    }
                    changes=updated
                    search.clear(); onlyRules=false
                    if (data.skipped.length) announce(win.caption("Клиентов без поддержки отдельного режима — ")+data.skipped.length+win.caption(". Они останутся как есть."),true)
                    else note=""
                    break
                }
                case "stage":
                    changes = data.changes; skipped=data.skipped; restoring=data.restore
                    stageName=data.restore ? win.caption(data.name) : data.name
                    if (pending) confirm.open()
                    else announce(skipped.length ? win.caption("Нет совпадений. Не найдено записей: ")+skipped.length : win.caption("Этот набор правил уже действует."),false)
                    break
                case "apply": changes=({}); restoring=false; skipped=[]; stageName=""; break
                case "message": announce(data.message,data.error); break
            }
        }
    }
    component Txt: Text {
        color: win.ink; font.pixelSize: 14; textFormat: Text.PlainText
        verticalAlignment: Text.AlignVCenter
        elide: Text.ElideRight
    }
    component Btn: Button {
        id: b
        property bool primary: false
        property bool flatStyle: false
        property string symbol: ""
        property bool selected: false
        property color fg: primary ? "white" : (selected ? win.blue : win.ink)
        padding: 12; verticalPadding: 8
        implicitHeight: 38
        opacity: enabled ? 1 : .48
        HoverHandler { cursorShape: Qt.PointingHandCursor }
        background: Rectangle {
            radius: 8
            color: b.primary ? (b.hovered ? "#0e50bd" : "#1665df") : b.selected ? win.tint :
                   b.hovered ? win.line : b.flatStyle ? "transparent" : win.paper
            border.width: b.visualFocus || (!b.primary && !b.selected && !b.flatStyle) ? 1 : 0
            border.color: b.visualFocus ? win.blue : win.line
        }
        contentItem: RowLayout {
            spacing: 10
            Image {
                visible: b.symbol !== ""
                source: visible ? win.svg(b.symbol,b.fg) : ""
                sourceSize: Qt.size(19,19)
                Layout.preferredWidth: 19; Layout.preferredHeight: 19
            }
            Txt {
                visible: !!b.text
                text: b.text; color: b.fg
                font.weight: Font.Medium
                horizontalAlignment: b.flatStyle ? Text.AlignLeft : Text.AlignHCenter
                Layout.fillWidth: true
            }
        }
    }
    component PreferenceSwitch: Switch {
        id: sw
        padding: 3
        implicitWidth: 56; implicitHeight: 34
        indicator: Rectangle {
            x: 4; y: 4; width: 48; height: 26; radius: 13
            color: sw.checked ? "#1665df" : (win.dark ? "#566274" : "#8997a8")
            opacity: sw.enabled ? 1 : .64
            border.color: sw.visualFocus ? win.blue : "transparent"
            border.width: sw.visualFocus ? 2 : 0
            Rectangle {
                x: sw.checked ? 25 : 3; y: 3; width: 20; height: 20; radius: 10
                color: "white"
                Behavior on x { NumberAnimation { duration: 100 } }
            }
        }
        contentItem: Item {}
        HoverHandler { cursorShape: Qt.PointingHandCursor }
    }
    component SteamSwitch: PreferenceSwitch {
        enabled: win.joyEditable && (!win.joyUnavailable || win.joyEnabled)
        checked: win.joyEnabled
        Accessible.name: win.caption("Разделять трафик Steam")
        Accessible.description: win.joyHint
        onClicked: {
            const selected=checked
            checked=Qt.binding(function() {return win.joyEnabled})
            win.joySave({target:"enabled",value:selected})
        }
    }
    Confirm {
        id: clearGamePrefs
        title: win.caption("Сбросить сохранённые маршруты игр?")
        description: win.caption("Будут удалены только индивидуальные настройки разделения Steam, включая удалённые игры. Обычные правила NoVPN и ViaVPN сохранятся.")
        action: win.caption("Сбросить")
        onAccepted: joySave({target:"reset",confirmed:true})
    }
    component Divider: Rectangle { color: win.line; implicitHeight: 1; Layout.fillWidth: true }
    component Confirm: Dialog {
        id: dlg
        property string description
        property string action
        width: Math.min(win.width-60,475); anchors.centerIn: Overlay.overlay
        modal: true; padding: 22
        background: Rectangle { color: win.paper; radius: 14; border.color: win.line }
        header: Txt { text: dlg.title; font.pixelSize: 19; font.bold: true; leftPadding: 22; topPadding: 20 }
        contentItem: ColumnLayout {
            spacing: 20
            Txt { objectName: "dialogDescription"; text: dlg.description; Layout.fillWidth: true; wrapMode: Text.Wrap; elide: Text.ElideNone; lineHeight: 1.25 }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                Btn { objectName: "dialogCancel"; text: win.caption("Отмена"); onClicked: dlg.reject() }
                Btn { objectName: "dialogAction"; text: dlg.action; primary: true; onClicked: dlg.accept() }
            }
        }
    }

    component Body: Txt {
        color: win.sub; font.pixelSize: 13; wrapMode: Text.Wrap
        elide: Text.ElideNone; lineHeight: 1.21; Layout.fillWidth: true
    }
    component Heading: Txt {
        font.weight: Font.DemiBold; font.pixelSize: 17; Layout.fillWidth: true
    }
    component DnsToggle: Switch {
        id: secureDns
        indicator: Rectangle {
            width: 44; height: 24; radius: 12; x: secureDns.leftPadding
            y: (secureDns.height-height)/2
            color: secureDns.checked ? "#1765d6" : (win.dark ? "#465268" : "#748199")
            opacity: secureDns.enabled ? 1 : .55
            border.width: secureDns.visualFocus ? 2 : 0; border.color: win.ink
            Rectangle {
                width: 18; height: 18; radius: 9; color: "#ffffff"; y: 3
                x: 3 + secureDns.visualPosition * (parent.width-width-6)
            }
        }
    }
    component Field: TextField {
        id: field
        Layout.fillWidth: true; Layout.preferredHeight: 40
        color: win.ink; placeholderTextColor: win.sub
        font.pixelSize: 14; leftPadding: 12
        background: Rectangle {
            color: win.paper; border.color: field.activeFocus ? win.blue : win.line; radius: 8
        }
    }
    component Choice: ComboBox {
        id: choice
        property bool changed: false
        Layout.preferredWidth: 188; Layout.preferredHeight: 38
        font.pixelSize: 14
        background: Rectangle { radius: 8; color: win.paper
            border.color: choice.activeFocus || choice.hovered || choice.changed ? win.blue : win.line }
        contentItem: Txt { text: choice.displayText; leftPadding: 7; opacity: choice.enabled ? 1 : .55 }
        indicator: Image { x: choice.width-27; y: 11; sourceSize: Qt.size(16,16); source: win.svg("M5 9l7 7 7-7",win.sub) }
    }
    component Alert: Rectangle {
        id: bar
        property string message
        property bool caution: false
        Layout.fillWidth: true; implicitHeight: alertLabel.implicitHeight+21
        radius: 9; color: caution ? win.sand : win.tint
        Body { id: alertLabel; x: 14; anchors.verticalCenter: parent.verticalCenter; width: parent.width-28
            color: bar.caution ? win.warning : win.blue; text: bar.message }
    }
    component Box: Rectangle {
        id: box
        default property alias childrenContent: boxContent.data
        property int inset: 18
        implicitHeight: boxContent.implicitHeight+inset*2; Layout.fillWidth: true; radius: 12
        color: win.paper; border.color: win.line
        ColumnLayout { id: boxContent; x: box.inset; y: box.inset; width: box.width-box.inset*2; spacing: 11 }
    }
    component PageScroll: ScrollView {
        id: view
        default property alias pageContent: columns.data
        Layout.fillWidth: true; Layout.fillHeight: true; clip: true
        contentWidth: availableWidth; contentHeight: columns.implicitHeight+30
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
        ColumnLayout { id: columns; x: 27; width: view.availableWidth-55; spacing: 15 }
    }
    Dialog {
        id: shortcutOffer
        objectName: "shortcutOffer"
        modal: true; padding: 23
        anchors.centerIn: Overlay.overlay
        width: Math.min(544,win.width-70)
        closePolicy: Popup.CloseOnEscape
        property var plan: ({})
        function decide(restore) {
            if (!plan.token) return
            let token=plan.token
            plan=({})
            close()
            send("shortcutDecision",{token:token,restore:restore})
        }
        onRejected: decide(false)
        background: Rectangle { radius: 15; color: win.paper; border.color: win.line }
        contentItem: ColumnLayout {
            spacing: 14
            Heading { text: win.caption("Восстановить исходные ярлыки?"); font.pixelSize: 21 }
            Body {
                text: win.caption("NoVPN сможет узнавать эти приложения при запуске из меню, с рабочего стола и из терминала. Выбранные маршруты сохранятся.")
            }
            Box {
                inset: 14
                Txt {
                    text: win.caption("Приложений — ")+(shortcutOffer.plan.migrated || 0)+win.caption("    ·    Ярлыков и записей автозапуска — ")+(shortcutOffer.plan.files || 0)
                    Layout.fillWidth: true; color: win.sub; font.pixelSize: 13
                }
                Body {
                    objectName: "shortcutNames"; textFormat: Text.PlainText
                    text: (shortcutOffer.plan.names || []).join(", ")
                    wrapMode: Text.Wrap
                    maximumLineCount: 4; elide: Text.ElideRight
                    font.weight: Font.Medium; color: win.ink
                    ToolTip.visible: truncated && namesHover.hovered
                    ToolTip.text: text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
                    HoverHandler { id: namesHover }
                }
                Body {
                    visible: !!shortcutOffer.plan.skipped
                    text: win.caption("Изменённые и несовместимые ярлыки останутся как есть. Пропущено — ")+(shortcutOffer.plan.skipped || 0)+"."
                    font.pixelSize: 13; color: win.sub
                }
            }
            Body {
                text: win.caption("Сначала NoVPN проверит новые правила, затем вернёт исходные команды запуска. Это можно сделать позже в разделе «Приложения → По файлу».")
            }
            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                Btn { text: win.caption("Оставить как есть"); objectName: "keepShortcuts"; onClicked: shortcutOffer.decide(false) }
                Btn { text: win.caption("Восстановить"); objectName: "confirmShortcuts"; primary: true; onClicked: shortcutOffer.decide(true) }
            }
        }
    }
    Dialog {
        id: fileRules
        objectName: "fileRules"
        modal: true
        width: Math.min(win.width-60,714)
        height: Math.min(win.height-50,596)
        anchors.centerIn: Overlay.overlay
        padding: 22
        closePolicy: tasks.fileRules ? Popup.NoAutoClose : Popup.CloseOnEscape
        property var rows: []
        readonly property var actions: ["direct","via","strict","routed"]
        readonly property var labels: [win.caption("Прямой · DNS системы"), "ViaVPN", win.caption("Только напрямую"), win.caption("Напрямую")]
        readonly property var explanations: [
            win.caption("Трафик пойдёт напрямую. DNS останется системным."),
            win.caption("Приложение использует обычный маршрут системы. Для работы через VPN включите туннель."),
            win.caption("Для торрентов. Данные и DNS идут через прямой адаптер. При его отключении связь блокируется."),
            win.caption("Прямой маршрут и DNS NoVPN. Настройка шифрования сохраняется.")
        ]
        property string status: ""
        property bool failed: false
        readonly property int existing: rows.findIndex(row=>row.path===filePath.text)
        readonly property string owner: existing>=0 ? (rows[existing].application || "") : ""
        function chooseFile(path) {
            filePath.text=path
            let row=rows.find(item=>item.path===path)
            fileMode.currentIndex=row ? actions.indexOf(row.mode) : win.nativeRules ? 3 : 0
            status=""
        }
        function updateRules(data) {
            let lastStatus=data.action==="list" ? status : ""
            failed=!!data.error
            if (failed) { status=data.error; return }
            rows=data.rows || []
            chooseFile("")
            if (data.action==="list") status=lastStatus
            else if (data.action==="remove") status=win.caption("Правило удалено. Изменение вступит в силу после перезапуска приложения.")
            else if (data.action!=="list") status=win.caption("Правило сохранено. Полностью закройте и заново запустите приложение.")
        }
        onOpened: {
            rows=[]; chooseFile(""); failed=false
            send("fileRules",{action:"list"})
        }
        background: Rectangle { radius: 15; color: win.paper; border.color: win.line }
        contentItem: ColumnLayout {
            spacing: 12
            RowLayout {
                Heading { text: win.caption("Маршрут по файлу"); font.pixelSize: 21 }
                Item { Layout.fillWidth: true }
                Btn {
                    objectName: "restoreShortcuts"
                    visible: win.nativeRules
                    text: tasks.shortcutPreview ? win.caption("Проверка…") : win.caption("Восстановить ярлыки")
                    enabled: !tasks.fileRules && !busy
                    onClicked: { autoReview=false; send("shortcutPreview",{automatic:false}) }
                    ToolTip.visible: hovered
                    ToolTip.text: win.caption("Проверить перенос ещё раз и вернуть подтверждённые оригиналы.")
                }
            }
            Body { text: win.nativeRules ? win.caption("Можно вернуть исходные ярлыки, сохранив маршруты. Перед восстановлением NoVPN покажет список приложений.") : win.caption("Правило для выбранного файла действует со следующего запуска.") }
            RowLayout {
                Field {
                    id: filePath; objectName: "appPath"
                    placeholderText: win.caption("/usr/bin/приложение")
                    Accessible.name: win.caption("Путь к программе")
                    onTextEdited: fileRules.status=""
                    enabled: !tasks.fileRules
                }
                Btn { text: win.caption("Обзор…"); objectName: "pickFile"; enabled: !tasks.fileRules; onClicked: send("pickFile") }
            }
            RowLayout {
                Choice {
                    id: fileMode; objectName: "fileMode"
                    model: win.nativeRules ? fileRules.labels : fileRules.labels.slice(0,3); currentIndex: 0
                    Accessible.name: win.caption("Режим соединений")
                    Layout.preferredWidth: 224
                    enabled: !tasks.fileRules && !fileRules.owner
                    onActivated: fileRules.status=""
                }
                Body { text: fileRules.owner ? win.caption("Измените правило для «")+fileRules.owner+win.caption("» во вкладке «Приложения».") : fileRules.explanations[fileMode.currentIndex] || ""; Layout.leftMargin: 8 }
            }
            RowLayout {
                Btn {
                    objectName: "saveFileRule"
                    text: fileRules.existing<0 ? win.caption("Добавить правило") : win.caption("Сохранить")
                    primary: true
                    enabled: !tasks.fileRules && !fileRules.owner && filePath.text.startsWith("/") &&
                             (fileRules.existing<0 || fileRules.rows[fileRules.existing].mode!==fileRules.actions[fileMode.currentIndex])
                    onClicked: send("fileRules",{action:fileRules.actions[fileMode.currentIndex],path:filePath.text})
                }
                Btn {
                    objectName: "removeFileRule"; text: win.caption("Удалить правило"); fg: win.danger
                    visible: fileRules.existing>=0 && !fileRules.owner; enabled: !tasks.fileRules
                    onClicked: send("fileRules",{action:"remove",path:filePath.text})
                }
                Item { Layout.fillWidth: true }
                Btn { text: win.caption("Готово"); objectName: "fileDone"; enabled: !tasks.fileRules; onClicked: fileRules.close() }
            }
            Body {
                objectName: "fileFeedback"; visible: !!text; text: win.caption(fileRules.status)
                color: fileRules.failed ? win.danger : win.mint
            }
            Divider {}
            Heading { text: win.caption("Сохранённые правила  ·  ")+fileRules.rows.length; font.pixelSize: 15 }
            ListView {
                id: fileList; objectName: "fileList"; Layout.fillHeight: true; Layout.fillWidth: true
                model: fileRules.rows; spacing: 4; clip: true
                ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                Txt {
                    anchors.centerIn: parent; visible: !fileList.count
                    text: tasks.fileRules ? win.caption("Читаю правила…") : win.caption("Вы ещё не добавили приложения.")
                    color: win.sub
                }
                delegate: ItemDelegate {
                    id: routeRow
                    required property var modelData
                    required property int index
                    objectName: "fileRow-"+index
                    width: fileList.width-12; height: 54; enabled: !tasks.fileRules
                    Accessible.name: modelData.path
                    background: Rectangle {
                        radius: 8
                        color: filePath.text===routeRow.modelData.path ? win.tint : routeRow.hovered ? win.line : win.side
                    }
                    contentItem: RowLayout {
                        ColumnLayout {
                            Layout.fillWidth: true; spacing: 1
                            Txt { text: routeRow.modelData.application || routeRow.modelData.name; font.weight: Font.Medium; Layout.fillWidth: true }
                            Txt { text: routeRow.modelData.path; elide: Text.ElideMiddle; color: win.sub; font.pixelSize: 12; Layout.fillWidth: true }
                        }
                        Txt {
                            text: fileRules.labels[fileRules.actions.indexOf(routeRow.modelData.mode)] || ""
                            color: win.blue; font.weight: Font.Medium; rightPadding: 8
                        }
                    }
                    onClicked: fileRules.chooseFile(modelData.path)
                }
            }
        }
    }

    component Metric: Rectangle {
        id: metric
        property string label
        property string value
        property color accent: win.ink
        Layout.fillWidth: true; Layout.preferredWidth: 1; implicitHeight: 86
        radius: 11; color: win.side
        ColumnLayout {
            anchors.fill: parent; anchors.margins: 15; spacing: 3
            Txt { text: metric.label; font.pixelSize: 13; color: win.sub; Layout.fillWidth: true }
            Txt { text: metric.value; font.pixelSize: 20; font.weight: Font.DemiBold; color: metric.accent; Layout.fillWidth: true }
        }
    }
    component ResultRow: RowLayout {
        id: result
        property var item
        Layout.fillWidth: true; spacing: 10
        ColumnLayout {
            spacing: 2; Layout.fillWidth: true; Layout.preferredWidth: 1
            Txt { text: win.caption(result.item.title); font.weight: Font.Medium; Layout.fillWidth: true }
            Body { text: win.caption(result.item.detail); font.pixelSize: 12 }
        }
        Body {
            text: win.caption(result.item.value); color: result.item.ok ? win.mint : win.sub; font.weight: Font.Medium
            horizontalAlignment: Text.AlignRight; Layout.preferredWidth: 1; Layout.maximumWidth: result.width*.48
        }
    }
    Confirm {
        id: repairPrompt; objectName: "repairPrompt"; title: win.caption("Восстановить файлы NoVPN?")
        action: win.caption("Восстановить")
        description: win.caption("Будет переустановлена ")+(audit.tag || "")+win.caption(" из подписанного комплекта. Настройки, правила, профили и копии сохранятся. После установки файлы будут проверены снова.\n\nСлужбы маршрутизации и DNS перезапустятся для всех пользователей. Закройте Steam и приложения с активными загрузками.")
        onAccepted: send("repairFiles",{tag:audit.tag})
    }
    Dialog {
        id: removalPrompt; objectName: "removalPrompt"
        width: Math.min(win.width-60,570); anchors.centerIn: Overlay.overlay
        modal: true; padding: 22
        onOpened: eraseWord.clear()
        onRejected: { review=({}); eraseWord.clear() }
        background: Rectangle { color: win.paper; radius: 14; border.color: win.line }
        header: Txt {
            text: review.purge ? win.caption("Удалить NoVPN и все его данные?") : win.caption("Удалить NoVPN ")+(review.tag || "")+"?"
            font.pixelSize: 19; font.bold: true; leftPadding: 22; topPadding: 20
        }
        contentItem: ColumnLayout {
            spacing: 13
            Body {
                color: win.ink
                text: win.caption("Службы, маршруты и DNS NoVPN будут отключены для всех пользователей компьютера. Сетевые соединения могут прерваться. Закройте Steam, торрент-клиенты и другие приложения с правилами.")
            }
            Body { text: win.caption("Будут возвращены исходные ярлыки (")+(review.shortcuts || 0)+win.caption(") и записи автозапуска (")+(review.startup || 0)+win.caption(") текущего пользователя.") }
            Divider {}
            Body {
                visible: !review.purge; color: win.mint
                text: win.caption("Сохраним настройки сети, профили и резервные копии. Активные правила можно будет вернуть из копии в разделе «Профили».")
            }
            Body {
                visible: !!review.purge; color: win.warning
                text: win.caption("Безвозвратно удалятся системные настройки и копии, ваши правила, профили, журнал менеджера и его резервные копии. Пользовательских файлов в списке — ")+(review.count || 0)+"."
            }
            Body {
                visible: !!review.purge; font.pixelSize: 12; maximumLineCount: 6
                text: "/etc/novpn.conf   ·   /etc/novpn-dns.conf   ·   /var/backups/novpn\n"+(review.state || "")+"\n"+(review.games || "")+win.caption("\n/run/novpn   ·   Временные файлы NoVPN")
            }
            Body { text: win.caption("Личные файлы других пользователей и экспортированные копии сохранятся.") }
            Field {
                id: eraseWord; objectName: "eraseWord"; visible: !!review.purge
                placeholderText: win.caption("Для подтверждения введите УДАЛИТЬ"); maximumLength: 7
                Accessible.name: placeholderText
            }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                Btn { objectName: "cancelRemoval"; text: win.caption("Отмена"); onClicked: removalPrompt.reject() }
                Btn {
                    objectName: "confirmRemoval"; text: review.purge ? win.caption("Удалить всё") : win.caption("Удалить NoVPN"); fg: win.danger
                    enabled: !!review.token && (!review.purge || eraseWord.text===win.caption("УДАЛИТЬ")) && win.serviceReady
                    onClicked: {
                        let request={token:review.token,confirmation:review.purge ? eraseWord.text : "keep"}
                        removalPrompt.accept(); eraseWord.clear(); review=({}); send("removeSystem",request)
                    }
                }
            }
        }
    }
    Dialog {
        id: maintenanceStatus; objectName: "maintenanceStatus"
        width: Math.min(win.width-60,510); anchors.centerIn: Overlay.overlay
        modal: true; padding: 22; closePolicy: Popup.NoAutoClose
        visible: !!tasks.maintenance || !!removedResult.removed
        background: Rectangle { color: win.paper; radius: 14; border.color: win.line }
        contentItem: ColumnLayout {
            spacing: 15
            RowLayout {
                BusyIndicator { running: !!tasks.maintenance; visible: running; Layout.preferredWidth: 29; Layout.preferredHeight: 29 }
                Heading { text: win.caption(removedResult.message) || win.caption("Обслуживание NoVPN") }
            }
            Body {
                text: !removedResult.removed ? win.caption("Подтвердите действие в системном окне. Дождитесь окончания операции.") :
                    removedResult.purge ? win.caption("Проверка оставшихся файлов завершена.") : win.caption("Настройки и резервные копии сохранены.")
            }
            Body { visible: !!removedResult.backup; text: win.caption("Копия правил\n")+(removedResult.backup || "") }
            Body {
                visible: !!removedResult.remaining?.length; color: win.warning
                text: win.caption("Остались файлы или компоненты (")+(removedResult.remaining?.length || 0)+")"
            }
            ScrollView {
                visible: !!removedResult.remaining?.length; Layout.fillWidth: true
                Layout.preferredHeight: Math.min(145,remainingList.implicitHeight)
                contentWidth: availableWidth
                Body { id: remainingList; text: (removedResult.remaining || []).join("\n"); width: parent.width; color: win.ink }
            }
            Btn { objectName: "finishRemoval"; visible: !!removedResult.removed; text: win.caption("Закрыть NoVPN"); Layout.alignment: Qt.AlignRight; primary: true; onClicked: send("exit") }
        }
    }
    Confirm {
        id: discard; objectName: "discardChanges"; title: win.caption("Выйти из NoVPN?"); description: win.caption("Несохранённые изменения будут потеряны.")
        action: win.caption("Выйти"); onAccepted: win.requestExit(true)
    }
    Confirm {
        id: confirmSplit; objectName: "splitPrompt"
        property string device
        property string route
        title: win.caption("Сравнить маршруты DNS?")
        action: win.caption("Сравнить")
        description: win.caption("NoVPN запросит у Cloudflare адрес vk.ru напрямую и example.com через VPN. Оба запроса шифруются. При сбое NoVPN попробует другой адрес Cloudflare на том же маршруте.")+
            (dnsReserveHint ? " " + dnsReserveHint : "")+"\n\n"+
            win.caption("Чтобы сравнить выходы в интернет, модуль запросит whoami.cloudflare на каждом соединении. Cloudflare увидит оба IP. NoVPN сравнит их в памяти и не сохранит. Проверка не меняет сеть и не открывает сайты.")
        onAccepted: {
            if (dirty || !installed || busy || tasks.connection || tasks.network ||
                    device!==(net.direct||"") || route!==(net.regular||"")) {
                splitResult={error:win.caption("Сеть изменилась. Повторите проверку.")}
                return
            }
            splitResult=({}); splitPending=true; splitChanged=false
            send("connection",{profile:"dns-split"})
        }
    }
    Confirm {
        id: confirmPrivacy; objectName: "privacyPrompt"
        property bool expectedDnsTls: false
        title: win.caption("Проверить прямое подключение?")
        action: win.caption("Проверить")
        description: win.caption("NoVPN запросит адрес example.com и откроет HTTPS-соединение с этим сайтом. Сайт увидит ваш прямой IP. ")+
            (expectedDnsTls ? win.caption("Проверка использует DNS over TLS через Cloudflare без перехода на открытый DNS. ") : win.caption("Шифрование DNS выключено. Запрос может быть виден провайдеру. "))+
            win.caption("История браузера, пароли и файлы не используются.")
        onAccepted: {
            if (net.dnsTls!==expectedDnsTls || dirty || !installed || busy || tasks.connection) {
                privacyResult={error:win.caption("Настройки изменились. Обновите сведения о сети и повторите проверку.")}
                return
            }
            privacyResult=({}); privacyChanged=false; privacyPending=true
            send("connection",{key:"",mode:1,profile:"host",host:"example.com",expectedDnsTls:expectedDnsTls})
        }
    }
    Confirm {
        id: confirmTest; objectName: "confirmConnection"
        property var request: ({})
        title: request.compareGet ? win.caption("Сравнить ответы HEAD и GET?") : win.caption("Проверить соединение?")
        action: request.compareGet ? win.caption("Сравнить") : win.caption("Проверить")
        description: win.caption("Правило «")+(testModes[request.mode] || "")+win.caption("». Проверяемые адреса — ")+
            (request.host && request.profile==="host" ? request.host : testHosts[testServices.indexOf(request.profile)] || "")+
            win.caption(". Серверы увидят адрес выбранного выхода. ")+
            ([1,3].includes(request.mode) ? win.caption("Будут отдельно проверены настроенные прямые DNS. ") : "")+
            (request.compareGet ?
                win.caption("NoVPN повторит HEAD. Только при ответе 405, 418 или 501 отправит GET / на тот же IP. Анализируются только заголовки. Без cookies, входа и перехода по ссылкам.") :
                request.profile==="host" ? win.caption("NoVPN отправит служебный запрос HEAD без входа, cookies и перехода по ссылкам. Страница в браузере не откроется.") :
                win.caption("В системном режиме выход зависит от состояния VPN. Данные аккаунта не отправляются."))
        onAccepted: {
            if (tasks.connection || busy || !installed) return
            if (!currentTest(request) || (request.compareGet && !canCompareSite)) {
                connection={error:win.caption("Параметры изменились. Проверьте адрес и правило ещё раз.")}
                return
            }
            lastTest=request
            connection=({})
            send("connection",request)
        }
    }
    Confirm {
        id: external
        property string kind
        title: kind==="ip" ? win.caption("Сравнить внешние IP?") : win.caption("Измерить задержку?")
        action: win.caption("Продолжить")
        description: kind==="ip" ?
            win.caption("NoVPN сделает два HTTPS-запроса к ifconfig.me. Сервис увидит оба адреса, в том числе IP провайдера. Результат появится только в этом окне.") :
            win.caption("На ")+targetBox.currentText+win.caption(" будут отправлены по шесть ICMP-запросов напрямую и по системному маршруту. Контрольный сервер увидит оба адреса.")
        onAccepted: send("compare",{action:kind,target:targetBox.currentText})
    }
    Confirm {
        id: confirmNetwork; objectName: "confirmNetwork"; title: win.caption("Обновить настройки сети?"); action: win.caption("Подтвердить")
        description: (happEdited && happDns ?
            win.caption("NoVPN будет отправлять DNS-запросы в Cloudflare по TLS. Прямых правил — ")+happCount+win.caption(". Остальные запросы пойдут через активный туннель. При отключённом VPN все запросы пойдут напрямую с шифрованием.\n\n")+
            win.caption("Список сохраняется в системной конфигурации и резервных копиях. При ошибке защиты запросы остановятся. Локальные имена могут перестать работать.\n\n") :
            autoDns && (adapterDnsEdited || happEdited) ?
            win.caption("В режиме «Авто» NoVPN шифрует прямые DNS-запросы через Cloudflare по TLS. DNS внутри VPN обрабатывает сам VPN. При отключении VPN защита действует сразу после возврата на прямой маршрут.\n\n")+
            (happCount ? win.caption("Список доменов сохранится и в этом режиме не используется. ") : "")+
            win.caption("Если защищённый DNS недоступен, прямые запросы остановятся. Локальные имена могут перестать открываться.\n\n") :
            !adapterDnsEdited ? "" :
            win.caption("Защищённый DNS отключится для всех прямых подключений NoVPN и адаптера. Провайдер сможет видеть открытые DNS-запросы.\n\n"))+
            (dnsReserveHint && (adapterDnsEdited || happEdited) && (autoDns || happDns) ?
                dnsReserveHint+"\n\n" : "")+
            win.caption("Изменения затронут всех пользователей. Соединения могут прерваться. Открытым приложениям может потребоваться перезапуск. Потребуется подтверждение администратора.")
        onAccepted: {
            if ((adapterDnsEdited && !config.canAdapterDns) || (happEdited && !config.canHappDns)) {
                announce(win.caption("Проверьте версию системных служб NoVPN."),true)
                return
            }
            let data={auto:autoIface,iface:iface,domains:domainList}
            if (adapterDnsEdited || happEdited) data.adapterDnsTls=adapterDnsTls
            if (happEdited) { data.happDns=happDns; data.happDirect=happDirect }
            send("configure",data)
        }
    }
    Confirm {
        id: deleteProfile; property string profile
        title: win.caption("Удалить профиль?"); action: win.caption("Удалить")
        description: win.caption("Профиль «")+profile+win.caption("» будет удалён. Текущие ярлыки останутся без изменений.")
        onAccepted: send("remove",{name:profile})
    }
    Dialog {
        id: exitList; objectName: "updateExitDialog"
        modal: true; padding: 22
        property var snapshot: ({})
        readonly property var rows: snapshot.rows || []
        width: Math.min(win.width-60,580)
        anchors.centerIn: Overlay.overlay
        background: Rectangle { radius: 14; color: win.paper; border.color: win.line }
        contentItem: ColumnLayout {
            spacing: 14
            Heading { text: win.caption("Обновление NoVPN ") + (exitList.snapshot.tag || ""); font.pixelSize: 20 }
            Body {
                color: win.ink
                text: exitList.rows.length ? win.caption("Проверьте список приложений с активными правилами. Сохраните работу и завершите матч перед подтверждением.") :
                        win.caption("Приложений с активными правилами не найдено. После проверки подписи NoVPN ещё раз проверит список и запустит обновление.")
            }
            ListView {
                id: exitRows; objectName: "updateExitRows"
                Layout.fillWidth: true
                Layout.preferredHeight: Math.min(232,win.height-404,contentHeight)
                visible: count>0; clip: true; spacing: 4; model: exitList.rows
                ScrollBar.vertical: ScrollBar {}
                delegate: Rectangle {
                    required property var modelData
                    width: exitRows.width-12; height: 55; radius: 8
                    color: modelData.manual ? win.sand : win.tint
                    RowLayout {
                        anchors.fill: parent; anchors.margins: 10; spacing: 10
                        ColumnLayout {
                            Layout.fillWidth: true; spacing: 1
                            Txt {
                                text: modelData.name; font.weight: Font.DemiBold
                                Layout.fillWidth: true; font.pixelSize: 14
                                ToolTip.visible: labelArea.containsMouse && truncated
                                ToolTip.text: modelData.name.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;")
                                MouseArea { id: labelArea; anchors.fill: parent; hoverEnabled: true; acceptedButtons: Qt.NoButton }
                            }
                            Txt { text: win.caption(modelData.role)+"   ·   PID "+modelData.pid; color: win.sub; font.pixelSize: 12 }
                        }
                        Txt {
                            color: modelData.manual ? win.warning : win.sub; font.pixelSize: 13
                            text: modelData.manual ? win.caption("Закройте вручную") : modelData.child ? win.caption("Дождаться выхода") : win.caption("Запросить выход")
                        }
                    }
                }
            }
            Body {
                visible: exitList.rows.length>0
                text: exitList.snapshot.manual ? win.caption("Не все процессы можно безопасно закрыть автоматически. Закройте отмеченные приложения и проверьте список снова.") :
                    win.caption("После проверки подписи NoVPN запросит выход и подождёт до 30 секунд. Если останутся активные приложения, обновление остановится. Запустить их снова можно вручную.")
            }
            Body { text: win.caption("Для обновления потребуется подтверждение администратора. Окно NoVPN откроется на этой же вкладке.") }
            RowLayout {
                Layout.fillWidth: true; spacing: 8
                Btn { text: win.caption("Отмена"); objectName: "cancelExitList"; onClicked: exitList.reject() }
                Item { Layout.fillWidth: true }
                Btn { text: win.caption("Проверить снова"); objectName: "refreshExitList"; visible: exitList.rows.length>0
                    onClicked: { exitList.reject(); requestInstall(updateTarget) } }
                Btn {
                    objectName: "confirmExitList"; primary: true
                    visible: !exitList.snapshot.manual
                    text: exitList.rows.length ? win.caption("Закрыть и обновить") : win.caption("Обновить NoVPN")
                    enabled: !!exitList.snapshot.token && serviceReady
                    onClicked: exitList.accept()
                }
            }
        }
        onOpened: exitRows.positionViewAtBeginning()
        onRejected: { send("cancelUpdatePlan"); snapshot=({}) }
        onAccepted: {
            const reviewed=Object.assign({},updateTarget,{review:snapshot.token})
            snapshot=({})
            send("install",reviewed)
        }
    }
    Confirm {
        id: localSetup
        title: installed ? win.caption("Обновить службы NoVPN?") : win.caption("Установить NoVPN?")
        action: installed ? win.caption("Обновить NoVPN") : win.caption("Установить")
        description: win.caption("Закройте Steam и игры. NoVPN проверит подпись комплекта ")+version+win.caption(" и сохранит настройки. Установщик запросит права администратора. Подключение может прерваться. После установки менеджер перезапустится на этой вкладке.")
        onAccepted: send("install",{local:true})
    }
    Confirm {
        id: install; title: win.caption("Обновить NoVPN?"); action: win.caption("Проверить и установить")
        property var requested: ({})
        description: win.caption("Закройте игры, Steam и торрент-клиенты. NoVPN проверит подпись версии ")+(requested.tag || "")+win.caption(" и сохранит настройки. Установщик запросит права администратора. Подключение может прерваться. После обновления менеджер перезапустится на этой вкладке.")
        onAccepted: send("install",requested)
    }
    Dialog {
        id: confirm; objectName: "reviewDialog"
        width: Math.min(win.width-60,620); anchors.centerIn: Overlay.overlay
        modal: true; padding: 23
        background: Rectangle { color: win.paper; radius: 14; border.color: win.line }
        contentItem: ColumnLayout {
            spacing: 15
            Heading { text: stageName || win.caption("Применить правила?"); font.pixelSize: 20 }
            Body { text: win.caption("Изменений: ")+count+win.caption(". Перед сохранением NoVPN создаст резервную копию.") }
            ListView {
                visible: count>0; model: modified; clip: true
                Layout.fillWidth: true; Layout.preferredHeight: Math.min(count*40,Math.max(80,win.height-535),240)
                ScrollBar.vertical: ScrollBar {}
                delegate: RowLayout {
                    required property var modelData
                    height: 40; width: ListView.view.width-14
                    Txt { text: win.appTitle(modelData); Layout.fillWidth: true; font.weight: Font.DemiBold }
                    Txt { text: label(modelData.key,mode(modelData)); color: win.blue }
                }
            }
            Body { visible: skipped.length>0; text: win.caption("Пропущено недоступных программ и игр: ")+skipped.length; color: win.warning }
            Body { visible: restoring; text: win.caption("Копия заменит пользовательские профили. Параметры сети откроются как черновик.") }
            Body { visible: modified.some(a=>a.key.endsWith(".desktop")); text: win.nativeRules && !win.routeWarning ? win.caption("NoVPN применит правила по файлу и вернёт исходные ярлыки после проверки. Для несовместимых команд сохранится запуск через ярлык.") : win.caption("Изменятся ярлыки меню и одноимённые записи автозапуска.") }
            Body { visible: modified.some(a=>!a.key.endsWith(".desktop") && mode(a)>0)
                text: win.caption("Для игр будет установлен обработчик NoVPN в ~/.local/bin. Неизвестный обработчик останется без изменений.") }
            Alert { caution: true
                message: disablingStrict && enablingStrict ? win.caption("У части клиентов снимается привязка, их трафик может попасть в VPN. Для остальных выбран прямой DNS ")+win.directDnsProvider+win.caption(". Участники раздачи увидят IP провайдера.") :
                    disablingStrict ? win.caption("У выбранных торрент-клиентов снимается привязка. Их соединения и DNS снова могут попасть в VPN.") :
                    enablingStrict ? win.caption("Участники раздачи увидят IP провайдера. Запросы DNS пойдут напрямую к ")+win.directDnsProvider+win.caption(". Закройте уже запущенные клиенты и откройте их из меню.") :
                    win.caption("При прямом подключении сайты видят IP провайдера. Kill Switch может заблокировать соединение. Без этой защиты при обрыве VPN другой трафик тоже может пойти напрямую.")
            }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                Btn { objectName: "reviewBack"; text: win.caption("Назад"); onClicked: confirm.reject() }
                Btn { objectName: "reviewSave"; text: win.caption("Сохранить"); primary: true; enabled: !busy; onClicked: confirm.accept() }
            }
        }
        onAccepted: send("apply",{changes:changes})
    }
    RowLayout {
        anchors.fill: parent; spacing: 0
        Rectangle {
            color: win.side; Layout.preferredWidth: 215; Layout.fillHeight: true
            Rectangle { anchors.right: parent.right; height: parent.height; width: 1; color: win.line }
            ColumnLayout {
                anchors.fill: parent; anchors.margins: 14; spacing: 4
                RowLayout {
                    Layout.leftMargin: 9; Layout.topMargin: 10; Layout.bottomMargin: 18; spacing: 11
                    Image { source: "image://apps/logo"; sourceSize: Qt.size(40,40); Layout.preferredWidth: 40; Layout.preferredHeight: 40 }
                    Txt { text: "NoVPN"; font.pixelSize: 23; font.weight: Font.Bold }
                }
                Repeater {
                    model: [0,1,2,3,4,10,5,6,7,8]
                    ColumnLayout {
                        id: nav
                        required property int modelData
                        readonly property int slot: modelData
                        Layout.fillWidth: true; spacing: 0
                        Divider { visible: nav.slot===4; Layout.topMargin: 9; Layout.bottomMargin: 13 }
                        Btn {
                            Layout.fillWidth: true; implicitHeight: win.height<700 ? 36 : 42
                            objectName: "nav-"+nav.slot; symbol: symbols[nav.slot]; text: names[nav.slot]; selected: page===nav.slot || (page===9 && nav.slot===10)
                            flatStyle: true; onClicked: page = nav.slot
                            Rectangle {
                                visible: (nav.slot===4 && dirty) || (nav.slot===7 && (!!release.newer || localInstaller)) || (nav.slot===2 && browserIssues>0)
                                width: 7; height: 7; radius: 4; color: win.blue
                                anchors.right: parent.right; anchors.rightMargin: 12; anchors.verticalCenter: parent.verticalCenter
                            }
                        }
                    }
                }
                Item { Layout.fillHeight: true }
                Btn {
                    visible: hasTray; flatStyle: true; Layout.fillWidth: true
                    symbol: "M5 5v11h14V5z M3 20h18 M12 7v6m-3-3 3 3 3-3"
                    objectName: "hideToTray"; text: win.caption("Свернуть в трей"); onClicked: send("hide")
                }
                Divider { Layout.bottomMargin: 10 }
                RowLayout {
                    Layout.leftMargin: 9; spacing: 8
                    Rectangle { width: 8; height: 8; radius: 4; color: net.good ? win.mint : win.warning }
                    Txt { text: win.caption(net.iface); font.weight: Font.DemiBold; Layout.fillWidth: true }
                }
                Txt { text: win.caption(net.state); color: win.sub; font.pixelSize: 12; Layout.leftMargin: 25; Layout.bottomMargin: 9 }
            }
        }
        ColumnLayout {
            Layout.fillWidth: true; Layout.fillHeight: true; spacing: 0
            RowLayout {
                Layout.fillWidth: true; Layout.margins: 26; Layout.bottomMargin: 7
                Btn {
                    objectName: "backToExtras"; visible: page===9; flatStyle: true
                    symbol: "M20 12H4m7-7-7 7 7 7"; Accessible.name: win.caption("К разделу Дополнительно")
                    implicitWidth: 38; Layout.rightMargin: 3; onClicked: page=10
                }
                Txt { text: browserView ? win.caption("Electron и Chromium") : page===2 && launchView ? win.caption("Запуски Steam") : names[page]; font.pixelSize: 26; font.weight: Font.Bold; Layout.fillWidth: true }
                Txt {
                    visible: page===9; font.pixelSize: 14; font.weight: Font.Medium
                    text: tasks.joySet ? win.caption("Сохраняем…") : !joyPreferences.revision ? win.caption("Разделение Steam") :
                          joyEnabled ? win.caption("Включено") : win.caption("Выключено")
                    color: joyEnabled ? win.mint : win.sub
                    objectName: "joySwitchState"
                }
                SteamSwitch { visible: page===9; objectName: "joySwitch"; Layout.rightMargin: 10 }
                Btn {
                    objectName: "byFileButton"
                    visible: page===0 && win.byFile
                    text: win.caption("По файлу")
                    symbol: "M5 3h9l5 5v13H5z M14 3v6h5 M9 15h6 M12 12v6"
                    enabled: !busy && !pending
                    onClicked: fileRules.open()
                }
                Btn {
                    objectName: "torrentCheck"
                    visible: page===0 && torrents && strictReady
                    text: tasks.torrentCheck ? win.caption("Проверка…") : win.caption("Проверить привязку")
                    symbol: symbols[3]; enabled: !busy && !tasks.torrentCheck
                    onClicked: send("torrentCheck")
                }
                Btn {
                    visible: page===1; text: win.caption("Тест связи"); symbol: symbols[3]
                    onClicked: { page=3; checksPage.currentIndex=0 }
                }
                Btn {
                    objectName: "refreshPage"; visible: [0,1,3,4,6,9].includes(page); symbol: reloadIcon
                    text: page===3 && tasks.advanced ? win.caption("Проверка…") : win.caption("Обновить")
                    enabled: !busy && !pending && !tasks.advanced && !tasks.joyPlan; onClicked: refresh()
                }
                Btn {
                    objectName: "browserReport"
                    visible: page===2 && !launchView
                    text: browserView ? win.caption("Графики трафика") : win.caption("Electron и Chromium")+(browserIssues ? " · "+browserIssues : "")
                    fg: browserIssues && !browserView ? win.warning : win.ink
                    onClicked: { browserView=!browserView; if (browserView) send("browsers") }
                }
                Btn {
                    objectName: "steamLaunches"
                    visible: page===1 || (page===2 && !browserView)
                    text: page===2 && launchView ? win.caption("Графики трафика") : win.caption("Запуски Steam")
                    symbol: page===2 && launchView ? symbols[2] : symbols[1]
                    onClicked: { page=2; launchView=!launchView }
                }
                Btn { visible: page===2 && scope!=="" && !launchView && !browserView; text: win.caption("Все процессы"); onClicked: scope="" }
            }
            Body {
                Layout.leftMargin: 27; Layout.rightMargin: 26; Layout.bottomMargin: 18
                color: (!installed && page!==8) || (page===0 && !!routeWarning) || (page===1 && (!steamDirect || !support)) ? win.warning : win.sub
                font.pixelSize: 14
                text: !installed && page!==8 ? win.caption("Установите NoVPN для управления правилами. Доступен только просмотр.") :
                      page===0 && routeWarning ? win.caption("Правила по файлу не подтверждены. ")+win.caption(routeWarning) :
                      page===0 && nativeRules ? win.caption("NoVPN распознаёт приложения по исполняемому файлу. Новые правила действуют после перезапуска приложения.") :
                      page===1 && !support ? win.caption("Для игр нужен обработчик Steam из комплекта NoVPN.") :
                      page===1 && !steamDirect ? win.caption("Для индивидуальных правил запустите клиент Steam через NoVPN.") :
                      browserView ? win.caption("Группа задаёт правило для новых соединений. Выходной интерфейс виден только при передаче данных.") :
                      page===2 && launchView ? win.caption("Как NoVPN распознал игру, выбрал правило и проверил исходящий трафик.") : hints[page]
            }

            ColumnLayout {
                visible: rulePage; Layout.fillWidth: true; Layout.fillHeight: true; spacing: 0
                RowLayout {
                    Layout.fillWidth: true; Layout.leftMargin: 26; Layout.rightMargin: 26; Layout.bottomMargin: 15; spacing: 10
                    Field {
                        id: search; objectName: "search"
                        placeholderText: page===0 ? win.caption("Название или файл ярлыка") : win.caption("Название или AppID")
                        leftPadding: 39; rightPadding: 34
                        Image { x: 12; y: 11; sourceSize: Qt.size(18,18); source: win.svg("M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0m-2 5 6 6",win.sub) }
                        ToolButton {
                            anchors.right: parent.right; anchors.verticalCenter: parent.verticalCenter
                            visible: !!search.text; width: 35; height: 35; onClicked: search.clear()
                            icon.source: win.svg(cross,win.sub); Accessible.name: win.caption("Очистить поиск")
                        }
                    }
                    Choice {
                        id: groupFilter; objectName: "categoryFilter"
                        visible: page===0
                        Layout.preferredWidth: win.width<1020 ? 176 : 213
                        model: categories.map(g=>win.caption(g.title)+"  ·  "+g.count)
                        currentIndex: Math.max(0,categories.findIndex(g=>g.key===category))
                        Accessible.name: win.caption("Категория приложений")
                        onActivated: function(index) {
                            category=categories[index].key
                            search.clear(); onlyRules=false; list.positionViewAtBeginning()
                        }
                    }
                    Btn { text: win.caption("Все"); selected: !onlyRules; onClicked: onlyRules=false }
                    Btn { text: page===0 ? win.caption("С правилом") : win.caption("Свои правила"); selected: onlyRules; onClicked: onlyRules=true }
                }
                Rectangle {
                    objectName: "categoryPanel"
                    visible: page===0 && !!category
                    Layout.fillWidth: true; Layout.leftMargin: 26; Layout.rightMargin: 26; Layout.bottomMargin: 15
                    implicitHeight: categoryActions.implicitHeight+30
                    radius: 11; color: torrents && protectedCount ? win.sea : win.tint
                    RowLayout {
                        id: categoryActions
                        anchors.verticalCenter: parent.verticalCenter
                        x: 16; width: parent.width-32; spacing: 10
                        ColumnLayout {
                            Layout.fillWidth: true; spacing: 5
                            Heading {
                                font.pixelSize: 15
                                text: torrents ? (protectedCount ? win.caption("Выбрано ")+protectedCount+win.caption(" из ")+members.length+win.caption("  ·  только через ")+win.caption(net.iface) :
                                                  win.caption("Привязка к ")+win.caption(net.iface)+win.caption(" и отдельный DNS")) :
                                    vpnClients ? win.caption("Системный маршрут для VPN") : win.caption("Общий маршрут для категории")
                            }
                            Body {
                                color: win.ink
                                text: torrents ? (protectedCount ? "DNS "+win.directDnsProvider+win.caption(". При потере адаптера передача блокируется.") :
                                                 win.caption("В режиме «Только напрямую» и трафик, и DNS идут через этот адаптер. При его отключении передача блокируется.")) :
                                    vpnClients ? win.caption("Клиенты сами управляют туннелем. Правила других категорий на них не влияют.") :
                                    (rows.length<members.length ? win.caption("Действие затронет всю категорию, включая скрытые приложения. Всего — ")+members.length+"." :
                                     win.caption("Приложений в категории — ")+members.length+win.caption(". Выберите общий маршрут, затем укажите исключения в списке."))
                            }
                            Body {
                                visible: torrents && (!!strictProblem || members.some(a=>!a.strict))
                                color: win.warning
                                text: win.caption(strictProblem) || win.caption("Доступно для нативных qBittorrent, Transmission, KTorrent и Hydra Launcher. Остальные ярлыки будут пропущены.")
                            }
                        }
                        Btn {
                            objectName: "groupReset"
                            visible: !vpnClients && !torrents || members.some(a=>mode(a)>0)
                            enabled: !busy && installed && members.some(a=>mode(a)>0)
                            text: win.caption("Как в системе"); onClicked: selectGroup(0)
                        }
                        Btn {
                            objectName: "groupDirect"
                            visible: !vpnClients && (!torrents || strictReady)
                            primary: true
                            enabled: !busy && installed && members.some(a=>torrents ? a.strict && mode(a)!==3 : mode(a)!==1)
                            text: torrents ? (enabled ? win.caption("Только напрямую") : protectedCount ? win.caption("Выбрано") : win.caption("Недоступно")) : win.caption("Напрямую")
                            onClicked: selectGroup(torrents ? 3 : 1)
                        }
                    }
                }
                Divider {}
                ListView {
                    id: list; clip: true; Layout.fillHeight: true; Layout.fillWidth: true
                    model: rows; boundsBehavior: Flickable.StopAtBounds
                    ScrollBar.vertical: ScrollBar {}
                    delegate: Item {
                        required property var modelData
                        id: cell
                        property var item: modelData
                        property bool direct: page===0 ? mode(item)>0 : mode(item)===1 || (mode(item)===0 && steamDirect && !item.system)
                        width: list.width
                        height: page === 1 ? 80 : 70
                        Rectangle { height: 1; color: win.line; anchors.bottom: parent.bottom; x: 26; width: parent.width-52 }
                        RowLayout {
                            anchors.fill: parent; anchors.leftMargin: 27; anchors.rightMargin: 27; spacing: 14
                            Rectangle {
                                implicitWidth: page===1 ? 108 : 39; implicitHeight: page===1 ? 51 : 39
                                radius: 7; color: page===1 ? win.side : "transparent"
                                Image {
                                    id: art; anchors.fill: parent; fillMode: Image.PreserveAspectFit
                                    sourceSize: Qt.size(216,102); source: cell.item.icon || ""
                                    asynchronous: page===1; cache: page!==0
                                }
                                Image { anchors.centerIn: parent; visible: art.status!==Image.Ready
                                    source: win.svg(page===1 ? symbols[1] : symbols[0],win.sub); sourceSize: Qt.size(24,24) }
                            }
                            ColumnLayout {
                                spacing: 3; Layout.fillWidth: true; Layout.preferredWidth: 1
                                Txt { text: win.appTitle(cell.item); font.weight: Font.DemiBold; font.pixelSize: 15; Layout.fillWidth: true
                                    ToolTip.visible: truncated && titleHover.hovered; ToolTip.text: text; HoverHandler { id: titleHover } }
                                Txt {
                                    property string sourceLabel: page===0 ? ruleSource(cell.item) : ""
                                    text: [sourceLabel, page===0 && !category ? win.caption(cell.item.categoryTitle) : "", win.caption(cell.item.detail)].filter(Boolean).join("  ·  ")
                                    color: ["offline","conflict"].includes(cell.item.backend) ? win.warning : win.sub
                                    font.pixelSize: 12; Layout.fillWidth: true
                                    ToolTip.visible: itemHelp.hovered && (truncated || !!sourceLabel)
                                    ToolTip.text: cell.item.backend==="manual" ? win.caption("Измените это правило в разделе «По файлу».") : text
                                    HoverHandler { id: itemHelp }
                                }
                            }
                            Txt {
                                visible: list.width>=745
                                text: page===1 && (!steamDirect || !support) ? win.caption("Неактивно") : cell.direct ? win.caption("Через ")+win.caption(net.iface) : win.caption("По умолчанию")
                                color: cell.direct && (page!==1 || (steamDirect && support)) ? win.mint : win.sub
                                font.pixelSize: 13; Layout.preferredWidth: 137
                            }
                            Btn {
                                visible: page===0 && cell.item.category!=="vpn"
                                objectName: "probe-"+cell.item.key
                                enabled: installed && !busy && !tasks.connection && !["offline","conflict"].includes(cell.item.backend)
                                flatStyle: true; symbol: symbols[3]
                                Accessible.name: win.caption("Проверить соединение · ")+win.appTitle(cell.item)
                                ToolTip.visible: hovered; ToolTip.text: win.caption("Проверить соединение")
                                onClicked: openTest(cell.item.key)
                            }
                            Choice {
                                id: routeChoice; objectName: "mode-"+cell.item.key
                                Layout.preferredWidth: page===1 ? 180 : 218
                                property var availableModes: routeValues(cell.item)
                                enabled: !busy && installed && (page!==1 || support) && availableModes.length>1
                                model: availableModes.map(value=>page===1 ? gameModes[value] :
                                       cell.item.backend==="manual" && cell.item.routeReason==="via" ? "ViaVPN" :
                                       ["conflict","offline"].includes(cell.item.backend) ? win.caption("Не подтверждено") : modeNames[value])
                                currentIndex: Math.max(0,availableModes.indexOf(mode(cell.item)))
                                onActivated: function(index) { change(cell.item,availableModes[index]) }
                                changed: changes[cell.item.key]!==undefined
                                Accessible.name: win.appTitle(cell.item)
                            }
                        }
                    }
                    Body {
                        anchors.centerIn: parent; visible: list.count===0
                        text: search.text ? win.caption("Ничего не найдено") : page===1 && !games.length ? win.caption("Не найдены установленные игры Steam") : win.caption("Нет выбранных правил")
                    }
                }
            }

            // Traffic is collected on visible activity and live session pages.
            ColumnLayout {
                visible: page===2 && !launchView && !browserView; Layout.fillWidth: true; Layout.fillHeight: true
                Layout.leftMargin: 27; Layout.rightMargin: 27; spacing: 13
                Box {
                    RowLayout {
                        Layout.fillWidth: true; spacing: 18
                        Heading { text: win.liveTitle(graph) || win.caption("Все процессы") }
                        Btn {
                            objectName: "activityTest"; text: win.caption("Проверка соединения"); symbol: symbols[3]
                            onClicked: openTest(apps.some(a=>a.key==="steam.desktop") ? "steam.desktop" : "")
                        }
                        Txt { text: "↓  "+win.caption(graph.rx); color: win.blue; font.weight: Font.DemiBold }
                        Txt { text: "↑  "+win.caption(graph.tx); color: win.mint; font.weight: Font.DemiBold }
                    }
                    Canvas {
                        id: chart; objectName: "chart"
                        property color gridColor: win.line
                        onGridColorChanged: requestPaint()
                        function rate(n) {
                            const units=[win.caption("Б/с"),win.caption("КиБ/с"),win.caption("МиБ/с"),win.caption("ГиБ/с")]
                            let i=0
                            while (n>=1024 && i<3) { n/=1024; i++ }
                            return n.toFixed(n>10 || i===0 ? 0 : 1).replace(".",win.english ? "." : ",")+" "+units[i]
                        }
                        property var points: graph.history
                        Layout.fillWidth: true; Layout.preferredHeight: Math.max(100, Math.min(175, win.height*.2))
                        onPointsChanged: if (visible) requestPaint()
                        onVisibleChanged: if (visible) requestPaint()
                        onWidthChanged: requestPaint()
                        onPaint: {
                            let ctx=getContext("2d")
                            ctx.reset()
                            if (!meter.items.length || (!graph.measured && !points.some(p=>p[0] || p[1]))) return
                            let scale=1024
                            for (let pair of points) scale=Math.max(scale,pair[0],pair[1])
                            let heightPx=height-20
                            let left=100
                            ctx.font="12px sans-serif"
                            ctx.textAlign="right"
                            ctx.textBaseline="middle"
                            ctx.fillStyle=win.sub
                            ctx.lineWidth=1; ctx.strokeStyle=chart.gridColor
                            for(let i=0;i<5;i++){
                                let y=Math.round(10+i*heightPx/4)+.5
                                if(i%2===0) ctx.fillText(chart.rate(scale*(1-i/4)),left-13,y)
                                ctx.beginPath(); ctx.moveTo(left,y); ctx.lineTo(width,y); ctx.stroke()
                            }
                            for (let c=0;c<2;c++) {
                                ctx.beginPath()
                                for (let j=0;j<points.length;j++){
                                    let x=left+(width-left)*(1-(points.length-1-j)/59)
                                    let h=10+heightPx*(1-points[j][c]/scale)
                                    if (j===0) ctx.moveTo(x,h); else ctx.lineTo(x,h)
                                }
                                ctx.lineWidth=2; ctx.strokeStyle=c ? win.mint : win.blue; ctx.stroke()
                                ctx.lineTo(width,heightPx+10); ctx.lineTo(left+(width-left)*(1-(points.length-1)/59),heightPx+10)
                                ctx.closePath(); ctx.globalAlpha=.10; ctx.fillStyle=c ? win.mint : win.blue; ctx.fill(); ctx.globalAlpha=1
                            }
                        }
                        Body {
                            anchors.centerIn: parent
                            visible: !meter.items.length || (!graph.measured && !chart.points.some(p=>p[0] || p[1]))
                            text: !meter.items.length ? win.caption("Пока нет запущенных приложений NoVPN") : meter.source==="none" ? win.caption("Счётчики недоступны") : win.caption("Собираю показания…")
                        }
                    }
                    RowLayout {
                        Body { text: win.caption("Последние 60 измерений") }
                        Txt { font.pixelSize: 12; color: win.sub; text: meter.isolated ? win.caption("Steam  ·  IPv4  ·  TCP и UDP") : meter.source==="nft" ? win.caption("IPv4 и IPv6  ·  TCP и UDP") :
                            meter.source==="tcp" ? win.caption("Только открытые TCP-соединения") : win.caption("Нет данных") }
                    }
                }
                Body {
                    text: meter.isolated ? win.caption("Скорость указана для всей группы. В каждой строке Steam видно, сколько данных идёт напрямую и через VPN.") : meter.source==="tcp" ? win.caption("Для учёта UDP и проверки выходного интерфейса нужны новые системные службы. Сейчас показана оценка по открытым TCP-сокетам.") :
                          meter.source==="nft" && !meter.finalDevices ? win.caption("В версии 2.0 интерфейс указан до перенаправления трафика. Для точного измерения обновите службы.") :
                          win.caption("Выберите процесс для отдельного графика. Игры в общей группе Steam учитываются вместе с клиентом.")
                }
                ListView {
                    id: live; clip: true; Layout.fillHeight: true; Layout.fillWidth: true
                    model: meter.items; ScrollBar.vertical: ScrollBar {}
                    delegate: Rectangle {
                        required property var modelData
                        id: itemLive; objectName: "row-"+modelData.scope
                        readonly property bool compact: !!modelData.splitLabel && live.width < 850
                        width: live.width; height: compact ? 81 : 65; radius: 8
                        color: scope===modelData.scope ? win.tint : liveHover.hovered ? win.side : "transparent"
                        HoverHandler { id: liveHover; cursorShape: Qt.PointingHandCursor }
                        TapHandler { onTapped: scope=scope===modelData.scope ? "" : modelData.scope }
                        RowLayout {
                            anchors.fill: parent; anchors.margins: 11; spacing: 12
                            ColumnLayout {
                                Layout.fillWidth: true; Layout.preferredWidth: 1; spacing: 2
                                Txt { text: win.liveTitle(modelData); font.weight: Font.DemiBold; Layout.fillWidth: true }
                                Txt { objectName: "speed-"+modelData.scope
                                    text: itemLive.compact ? win.caption(modelData.splitLabel).replace("   ·   ", "\n") :
                                          win.caption(modelData.splitLabel) || (modelData.torrent ? win.caption("Отдельный DNS  ·  ")+win.directDnsProvider : modelData.scope+(modelData.systemDns ? win.caption("   ·   DNS системы") : "")); font.pixelSize: 12; color: win.sub; Layout.fillWidth: true }
                            }
                            ColumnLayout {
                                Layout.preferredWidth: 137; spacing: 2
                                Txt { text: win.caption(modelData.routeLabel) || (modelData.torrent ? win.caption("Только напрямую") : modelData.mode==="direct" ? win.caption("Напрямую") : modelData.mode==="vpn" ? win.caption("Система") : win.caption("Неизвестно"))
                                    color: modelData.mode==="direct" ? win.mint : win.sub }
                                Txt { text: win.caption(modelData.path) || win.caption("Нет измерения"); font.pixelSize: 12; color: win.sub }
                            }
                            Txt { text: "↓  "+win.caption(modelData.rx); color: win.blue; Layout.preferredWidth: 110 }
                            Txt { text: "↑  "+win.caption(modelData.tx); color: win.mint; Layout.preferredWidth: 110 }
                        }
                    }
                }
            }

            PageScroll {
                visible: page===2 && browserView
                RowLayout {
                    Layout.fillWidth: true; spacing: 10
                    Body {
                        text: win.caption("Проверка выполняется локально. Версия движка сама по себе не определяет маршрут.")
                    }
                    Btn {
                        objectName: "recheckBrowsers"
                        text: tasks.browsers ? win.caption("Проверка…") : win.caption("Проверить")
                        enabled: !tasks.browsers
                        onClicked: send("browsers")
                    }
                }
                Alert {
                    visible: browserUnavailable || (!browserRows.length && !tasks.browsers)
                    caution: browserUnavailable
                    message: browserUnavailable ? win.caption("Проверка недоступна. Проверьте версию служб и права на папку сеанса.") :
                        win.caption("Нет отслеживаемых запусков. Полностью закройте приложение, включая трей, и запустите заново.")
                }
                Repeater {
                    model: browserView ? browserRows : []
                    delegate: Box {
                        id: browserCard
                        required property var modelData
                        readonly property var reading: meter.items.find(item=>item.scope===modelData.scope)
                        objectName: "browser-"+modelData.pid
                        RowLayout {
                            Layout.fillWidth: true; spacing: 12
                            Heading { text: browserCard.modelData.name+"   ·   PID "+browserCard.modelData.pid }
                            Btn {
                                visible: !!browserCard.reading; text: win.caption("График"); flatStyle: true
                                onClicked: { scope=browserCard.modelData.scope; browserView=false }
                            }
                        }
                        Body { text: win.caption(browserCard.modelData.engine); color: win.ink }
                        Body {
                            text: win.caption("Правило «")+(browserCard.modelData.strict ? win.caption("Только напрямую") : win.caption("Напрямую"))+win.caption("»   ·   ") +
                                  (browserCard.modelData.warning ? win.caption("Обнаружен выход из группы") :
                                   browserCard.modelData.escaped ? win.caption("Повторная проверка…") : win.caption("Основной процесс в группе NoVPN"))
                            color: browserCard.modelData.escaped ? win.warning : win.sub
                        }
                        Body {
                            text: browserCard.reading && browserCard.reading.observed ?
                                win.caption("Последний выход группы через ")+win.caption(browserCard.reading.observed)+"   ·   "+browserCard.reading.age+win.caption(" с назад") :
                                win.caption("Выходной интерфейс пока не измерен")
                        }
                        Alert {
                            visible: !!browserCard.modelData.warning || !!browserCard.modelData.tunnel
                            objectName: "browserWarning-"+browserCard.modelData.pid
                            caution: true
                            message: [browserCard.modelData.warning,browserCard.modelData.tunnel].filter(Boolean).map(win.caption).join(" ")
                        }
                    }
                }
            }

            PageScroll {
                visible: page===2 && launchView
                objectName: "launchPage"
                RowLayout {
                    Layout.fillWidth: true; spacing: 10
                    Rectangle { implicitWidth: 9; implicitHeight: 9; radius: 5; color: observing && !meter.limited ? win.mint : win.warning }
                    Txt {
                        Layout.fillWidth: true; font.weight: Font.DemiBold
                        text: observing ? win.caption("Наблюдатель Steam  ·  Rust") : meter.observer ? win.caption("Нет данных от наблюдателя NoVPN 2.1") : win.caption("Читаю данные службы…")
                    }
                    Txt { visible: observing; text: meter.observer==="events" ? win.caption("События системы") : win.caption("Резервный таймер"); color: win.sub; font.pixelSize: 13 }
                }
                Alert {
                    visible: !!meter.limited; caution: true
                    message: meter.observer==="invalid" ? win.caption("Не удалось прочитать данные службы. Проверьте версию NoVPN.") : win.caption("Часть процессов не проверена. Для этих запусков NoVPN не меняет правила.")
                }
                Box {
                    visible: !observing && !!meter.observer
                    Heading { text: localInstaller ? win.caption("Доступно обновление служб") : win.caption("Проверьте службу наблюдения") }
                    Body { text: localInstaller ?
                        win.caption("Сейчас установлена версия ")+(core || win.caption("без номера"))+win.caption(". Для отслеживания запусков нужны службы 2.1. Закройте Steam перед обновлением.") :
                        win.caption("Проверьте, запущена ли служба novpn-steam и включено ли отслеживание игр. Для просмотра цепочки процессов нужны компоненты 2.1.") }
                    Btn {
                        text: localInstaller ? win.caption("К обновлению") : win.caption("К службам"); primary: true
                        onClicked: { page=localInstaller ? 7 : 3; if (page===3) checksPage.currentIndex=1 }
                    }
                }
                Box {
                    visible: observing && launches.length===0
                    Heading { text: win.caption("Сейчас нет обнаруженных игр") }
                    Body { text: win.caption("Запустите игру из Steam. Здесь появятся её AppID, цепочка процессов и выбранное правило. Интерфейс появится после отправки первых пакетов.") }
                    Btn { text: win.caption("Правила игр"); onClicked: page=1 }
                }
                Repeater {
                    model: page===2 && launchView ? launches : []
                    delegate: Box {
                        id: launchCard
                        required property var modelData
                        readonly property var game: modelData
                        objectName: "launch-"+game.appid
                        RowLayout {
                            Layout.fillWidth: true; spacing: 12
                            Rectangle {
                                implicitWidth: 108; implicitHeight: 51; radius: 7; color: win.side
                                Image { id: launchArt; anchors.fill: parent; fillMode: Image.PreserveAspectFit
                                    sourceSize: Qt.size(216,102); source: launchCard.game.icon || ""; asynchronous: true }
                                Image { anchors.centerIn: parent; visible: launchArt.status!==Image.Ready
                                    source: win.svg(symbols[1],win.sub); sourceSize: Qt.size(24,24) }
                            }
                            ColumnLayout {
                                spacing: 4; Layout.fillWidth: true; Layout.preferredWidth: 1
                                Heading { text: launchCard.game.appid ? launchCard.game.title : win.caption(launchCard.game.title) }
                                Txt { objectName: "gameCount-"+launchCard.game.appid
                                    readonly property bool wholeGroup: launchCard.game.shared && !launchCard.game.isolated && launchCard.game.mode==="?"
                                    font.pixelSize: 12; color: win.sub; Layout.fillWidth: true
                                    text: "AppID "+(launchCard.game.appid || win.caption("не определён"))+
                                          (wholeGroup ? win.caption("   ·   Процессов в общей группе  ") : win.caption("   ·   Процессов игры  "))+launchCard.game.count }
                            }
                            Btn { objectName: "gameGraph-"+launchCard.game.appid; visible: !!launchCard.game.graph
                                text: win.caption("График"); symbol: symbols[2]; onClicked: { scope=launchCard.game.key; launchView=false } }
                        }
                        Divider {}
                        RowLayout {
                            Layout.fillWidth: true; spacing: 12
                            ColumnLayout {
                                Layout.fillWidth: true; Layout.preferredWidth: 1; spacing: 3
                                Txt { text: win.caption("Маршрут"); color: win.sub; font.pixelSize: 12 }
                                Txt { text: win.caption(launchCard.game.route); font.weight: Font.DemiBold; Layout.fillWidth: true
                                    color: launchCard.game.mode==="direct" ? win.mint : launchCard.game.issue ? win.warning : win.ink }
                                Body { text: win.caption(launchCard.game.reason)+(launchCard.game.systemDns ? win.caption(" · DNS системы") : "") }
                            }
                            ColumnLayout {
                                Layout.fillWidth: true; Layout.preferredWidth: 1; spacing: 3
                                Txt { text: launchCard.game.shared ? win.caption("Выход всей группы") : win.caption("Выходной интерфейс"); font.pixelSize: 12; color: win.sub }
                                Txt { objectName: "device-"+launchCard.game.appid; text: win.caption(launchCard.game.device) || win.caption("Нет измерения")
                                    Layout.fillWidth: true; font.weight: Font.DemiBold; color: launchCard.game.device ? win.blue : win.sub }
                                Body { text: !launchCard.game.device ? (launchCard.game.isolated ? (launchCard.game.mode==="?" ? win.caption("Нет данных сеанса") : win.caption("Ждём трафик")) : meter.finalDevices ? win.caption("Ждём трафик") : win.caption("Нужны счётчики 2.1")) :
                                      launchCard.game.age>0 ? launchCard.game.age+win.caption(" с назад") : win.caption("Сейчас") }
                            }
                        }
                        Alert {
                            visible: !!launchCard.game.issue || !!launchCard.game.degraded
                            caution: true
                            message: win.caption(launchCard.game.status) + (launchCard.game.wanted!==launchCard.game.route ? win.caption(" Выбрано «")+win.caption(launchCard.game.wanted)+win.caption("».") : "")
                        }
                        Divider {}
                        Body { text: win.caption("Распознавание  ·  ")+win.caption(launchCard.game.evidence) }
                        Body { visible: !!launchCard.game.chain; text: launchCard.game.chain; color: win.ink; font.weight: Font.Medium }
                        Body { text: launchCard.game.group; font.pixelSize: 12; wrapMode: Text.WrapAnywhere }
                    }
                }
                Body {
                    visible: observing && launches.length>0
                    text: meter.isolated ? win.caption("У игр с одинаковым режимом один график. DNS сеанса Steam проходит через VPN.") : win.caption("«Как в системе» зависит от подключения VPN. Исключения могут направить часть пакетов через другой интерфейс. У игр в общей группе Steam счётчик один.")
                }
            }

            PageScroll {
                visible: page===3
                id: checksScroll
                RowLayout {
                    visible: checksPage.currentIndex!==3
                    Layout.fillWidth: true; spacing: 12
                    Metric { label: win.caption("С меткой NoVPN"); value: net.direct || win.caption("Нет данных"); accent: net.good ? win.mint : win.ink }
                    Metric { label: win.caption("Системный маршрут"); value: net.regular || win.caption("Нет данных") }
                    Metric { label: net.adapterDnsTls ? win.caption("DNS на адаптере") : win.caption("Прямой DNS NoVPN"); value: net.dnsOk ? (net.dnsTls ? "DNS over TLS" : win.caption("Настроен")) : win.caption("Проверьте"); accent: net.dnsOk ? win.mint : win.warning }
                }
                RowLayout {
                    id: checksPage
                    property int currentIndex: 0
                    onCurrentIndexChanged: checksScroll.contentItem.contentY=0
                    Btn { text: win.caption("Проверка связи"); selected: checksPage.currentIndex===0; onClicked: checksPage.currentIndex=0 }
                    Btn { text: win.caption("Службы"); selected: checksPage.currentIndex===1; onClicked: checksPage.currentIndex=1 }
                    Btn { objectName: "extraChecks"; text: win.caption("DNS и конфликты"); selected: checksPage.currentIndex===2; onClicked: checksPage.currentIndex=2 }
                    Btn {
                        objectName: "connectionTab"; text: win.caption("Приложения"); selected: checksPage.currentIndex===3
                        onClicked: checksPage.currentIndex=3
                    }
                }
                Box {
                    visible: checksPage.currentIndex===3
                    Heading { text: win.caption("Проверка соединения") }
                    Body { text: win.caption("Разовая проверка выбранного правила. Приложение не запустится, маршруты не изменятся.") }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 12
                        ColumnLayout {
                            Layout.fillWidth: true; Layout.preferredWidth: 1; spacing: 4
                            Body { text: win.caption("Приложение") }
                            Choice {
                                id: testApp; objectName: "testApp"; Accessible.name: win.caption("Приложение для проверки")
                                Layout.fillWidth: true; Layout.preferredWidth: 1
                                enabled: !tasks.connection
                                model: [win.caption("Выбрать правило вручную")].concat(testApps.map(a=>win.appTitle(a)))
                                currentIndex: 1+testApps.findIndex(a=>a.key===testKey)
                                onActivated: function(index) { chooseTest(index ? testApps[index-1].key : "") }
                            }
                        }
                        ColumnLayout {
                            Layout.fillWidth: true; Layout.preferredWidth: 1; spacing: 4
                            Body { text: win.caption("Правило") }
                            Choice {
                                id: testMode; objectName: "testMode"; Accessible.name: win.caption("Правило теста")
                                property int manualMode: 0
                                Layout.fillWidth: true; Layout.preferredWidth: 1
                                enabled: !testEntry && !tasks.connection
                                model: testModes; currentIndex: testEntry ? (testEntry.routeReason==="via" ? 4 : testEntry.mode) : manualMode
                                onActivated: function(index) { manualMode=index; connection=({}) }
                            }
                        }
                    }
                    Body {
                        visible: !!testEntry && changes[testKey]!==undefined
                        color: win.warning; text: win.caption("Есть несохранённые изменения. Проверяется действующее правило.")
                    }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 10
                        Choice {
                            id: profileChoice; objectName: "testProfile"; Accessible.name: win.caption("Проверяемая служба")
                            Layout.preferredWidth: 195; model: testNames
                            enabled: !tasks.connection; onActivated: connection=({})
                        }
                        Field {
                            id: testHost; objectName: "testHost"; maximumLength: 253
                            visible: profileChoice.currentIndex===4
                            placeholderText: win.caption("Домен, например example.org")
                            enabled: !tasks.connection
                            onTextEdited: connection=({})
                        }
                        Body {
                            visible: profileChoice.currentIndex!==4
                            text: profileChoice.currentIndex===0 ? win.caption("Связь, магазин, загрузки") : testHosts[profileChoice.currentIndex] || ""
                        }
                        Btn {
                            objectName: "startConnection"; primary: !tasks.connection
                            text: tasks.connection ? win.caption("Остановить") : connection.title ? win.caption("Проверить снова") : win.caption("Проверить")
                            enabled: !!tasks.connection || (!busy && installed && (!testKey || !!testEntry)
                                && (profileChoice.currentIndex!==4 || testHost.text.trim().length>0))
                            onClicked: {
                                if (tasks.connection) send("stopConnection")
                                else {
                                    confirmTest.request={key:testKey,mode:testMode.currentIndex,
                                        profile:testServices[profileChoice.currentIndex],host:testHost.text.trim()}
                                    confirmTest.open()
                                }
                            }
                        }
                    }
                    Body {
                        visible: !tasks.connection && !connection.title && !connection.error
                        text: connection.cancelled ? win.caption("Проверка остановлена.") :
                            profileChoice.currentIndex===4 ? win.caption("Укажите только публичное имя сайта без пути, порта или параметров. Проверяется HTTPS по IPv4.") :
                            win.caption("Проверяется доступ к службе по IPv4. Вход в аккаунт и загрузка файлов не выполняются.")
                    }
                    RowLayout {
                        visible: !!tasks.connection; Layout.fillWidth: true
                        BusyIndicator { running: visible; Layout.preferredWidth: 26; Layout.preferredHeight: 26 }
                        Body { text: win.caption("Проверяю DNS, соединение и выходной интерфейс…") }
                    }
                    Alert { visible: !!connection.error; caution: true; message: win.caption(connection.error) || "" }
                }
                Box {
                    visible: checksPage.currentIndex===3 && !!connection.title && !tasks.connection
                    RowLayout {
                        Layout.fillWidth: true
                        Rectangle { width: 9; height: 9; radius: 5; color: resultColor(connection.severity) }
                        Body {
                            objectName: "diagnosisTitle"; text: win.caption(connection.title) || ""; color: win.ink
                            font.pixelSize: 17; font.weight: Font.DemiBold
                        }
                        Txt { text: connection.time || ""; color: win.sub; font.pixelSize: 12 }
                    }
                    Body { text: win.caption(connection.reason) || "" }
                    Btn {
                        objectName: "compareGet"; text: win.caption("Сравнить с GET")
                        visible: canCompareSite
                        enabled: !busy && installed && !tasks.connection
                        onClicked: {
                            confirmTest.request=Object.assign({}, lastTest, {compareGet:true})
                            confirmTest.open()
                        }
                    }
                    Body {
                        visible: !!connection.rows?.length
                        text: win.caption("Проверка  ·  ")+(win.caption(connection.mode) || "")+"     "+(connection.outputs?.length ?
                            win.caption("Первый интерфейс  ·  ")+connection.outputs.map(win.caption).join(", ") : win.caption("Нет подтверждения от счётчиков"))+
                            "     "+ms(connection.elapsedMs)
                        font.weight: Font.Medium
                    }
                    Body { objectName: "routeHint"; visible: !!text; text: win.caption(connection.routeHint) || "" }
                    Body { objectName: "dnsHint"; visible: !!text; text: win.caption(connection.dnsHint) || "" }
                    Divider {}
                    RowLayout {
                        Layout.fillWidth: true; visible: !!connection.rows?.length
                        Body { text: win.caption("Что проверяли"); Layout.preferredWidth: 150 }
                        Body { text: win.caption("Маршрут"); Layout.preferredWidth: 145 }
                        Body { text: win.caption("Результат"); Layout.preferredWidth: 168 }
                        Txt { text: win.caption("Время"); color: win.sub; horizontalAlignment: Text.AlignRight; Layout.preferredWidth: 80; font.pixelSize: 13 }
                    }
                    Repeater {
                        model: connection.rows || []
                        ColumnLayout {
                            id: measured; required property var modelData
                            Layout.fillWidth: true; spacing: 9
                            Divider {}
                            RowLayout {
                                Layout.fillWidth: true
                                Body { text: win.caption(measured.modelData.title); color: win.ink; font.weight: Font.Medium; Layout.preferredWidth: 150 }
                                Body { text: win.caption(measured.modelData.path); Layout.preferredWidth: 145 }
                                Body { text: win.caption(measured.modelData.result); color: resultColor(measured.modelData.status)
                                    font.weight: Font.DemiBold; Layout.preferredWidth: 168 }
                                Txt { text: ms(measured.modelData.ms); Layout.preferredWidth: 80; horizontalAlignment: Text.AlignRight; font.pixelSize: 13 }
                            }
                        }
                    }
                    Divider {}
                    Body { text: win.caption("Что можно сделать"); color: win.blue; font.weight: Font.DemiBold }
                    Body { text: win.caption(connection.action) || ""; color: win.ink }
                    Body { objectName: "siteHint"; visible: !!text; text: win.caption(connection.siteHint) || "" }
                    RowLayout {
                        Layout.fillWidth: true
                        visible: connection.vkMobile===true && lastTest.profile==="host" && currentTest(lastTest)
                        Field {
                            id: vkAddress; objectName: "vkMobileAddress"
                            text: "https://m.vk.ru/"; readOnly: true; selectByMouse: true
                            Accessible.name: win.caption("Мобильная версия ВК")
                        }
                        Btn {
                            objectName: "copyVkMobile"; text: win.caption("Скопировать адрес")
                            onClicked: {
                                vkAddress.selectAll(); vkAddress.copy(); vkAddress.deselect()
                                announce(win.caption("Адрес мобильной версии ВК скопирован."),false)
                            }
                        }
                    }
                    Btn {
                        id: expandedTests; objectName: "connectionDetails"; visible: !!connection.attempts?.length
                        checkable: true; flatStyle: true; fg: win.blue
                        text: checked ? win.caption("Скрыть подробности") : win.caption("Показать попытки и время ответа")
                    }
                    ColumnLayout {
                        Layout.fillWidth: true; visible: expandedTests.checked; spacing: 9
                        Body { text: (connection.profile==="host" || connection.profile==="models" ?
                            win.caption("Для HEAD и GET показано время запроса после установки HTTPS. Общее время каждой попытки включает новое соединение. ") :
                            win.caption("Время в строке включает все попытки. Службы проверяются параллельно. "))+
                            win.caption("Интерфейс сокета определён по исходному адресу. Счётчики группы не показывают дальнейший маршрут внутри VPN.") }
                        Repeater {
                            model: connection.attempts || []
                            ColumnLayout {
                                id: attempt; required property var modelData
                                readonly property var a: modelData
                                Layout.fillWidth: true; spacing: 3
                                Divider {}
                                Body { color: win.ink; text: (attempt.a.method ? attempt.a.method+"  ·  " : "")+attempt.a.target+"  ·  "+win.caption(attempt.a.result)+"  ·  "+ms(attempt.a.ms) }
                                Body { text: (attempt.a.device ? win.caption("Сокет ")+attempt.a.device+"   " : "")+
                                     (attempt.a.dnsMs!==null ? "DNS "+ms(attempt.a.dnsMs)+"   " : "")+
                                     (attempt.a.tcpMs!==null ? "TCP "+ms(attempt.a.tcpMs)+"   " : "")+
                                     (attempt.a.tlsMs!==null ? "TLS "+ms(attempt.a.tlsMs)+"   " : "")+
                                     (attempt.a.httpMs!=null ? "HTTP "+ms(attempt.a.httpMs)+"   " : "")+
                                     (attempt.a.queries ? win.caption("Запросов DNS — ")+attempt.a.queries : "") }
                            }
                        }
                    }
                }
                Box {
                    visible: checksPage.currentIndex===0
                    objectName: "privacyCard"
                    RowLayout {
                        Layout.fillWidth: true
                        Heading { text: win.caption("Что видит провайдер?") }
                        Txt { text: privacyResult.time || ""; color: win.sub; font.pixelSize: 12 }
                    }
                    Body { text: win.caption("Разовая проверка прямого подключения к example.com. Браузер и другие приложения могут использовать свои настройки DNS и шифрования.") }
                    RowLayout {
                        Layout.fillWidth: true
                        Btn {
                            objectName: "privacyCheck"; primary: !privacyPending
                            text: privacyPending ? win.caption("Остановить") : privacyResult.time ? win.caption("Проверить снова") : win.caption("Проверить")
                            enabled: privacyPending || (!busy && !tasks.connection && !tasks.network && installed && !dirty && typeof net.dnsTls==="boolean")
                            onClicked: if (privacyPending) send("stopConnection"); else {
                                confirmPrivacy.expectedDnsTls=net.dnsTls
                                confirmPrivacy.open()
                            }
                        }
                        Btn {
                            objectName: "privacySettings"; text: win.caption("Настроить DNS")
                            enabled: !busy && !tasks.connection
                            onClicked: {
                                page=4
                                networkScroll.dnsRequested=true
                                Qt.callLater(networkScroll.showDns)
                            }
                        }
                        Btn {
                            objectName: "splitLink"; text: win.caption("Разделение DNS")
                            onClicked: checksPage.currentIndex=2
                        }
                        BusyIndicator { visible: privacyPending; running: visible; Layout.preferredWidth: 24; Layout.preferredHeight: 24 }
                    }
                    Body {
                        visible: !privacyPending && (!installed || dirty || !!privacyResult.cancelled || !!privacyResult.error || (!!privacyResult.time && !privacyResult.privacy))
                        text: !installed ? win.caption("Установите службы NoVPN для проверки прямого подключения.") :
                            dirty ? win.caption("Примените или сбросьте изменения сети перед проверкой.") :
                            privacyResult.cancelled ? win.caption("Проверка остановлена.") : win.caption(privacyResult.error) || win.caption(privacyResult.reason) || win.caption("Не удалось подтвердить сетевой режим.")
                        color: win.warning
                    }
                    ColumnLayout {
                        Layout.fillWidth: true; spacing: 10; visible: !!privacyResult.privacy && !privacyPending && !dirty && installed
                        Divider {}
                        ResultRow { objectName: "privacyDns"; item: ({title:win.caption("Запрос имени сайта"),detail:win.caption("От компьютера до DNS-сервера"),value:privacyDns,ok:privacy.dns==="dot-replied"}) }
                        ResultRow { item: ({title:win.caption("Содержимое страницы"),detail:win.caption("Путь и данные в HTTPS"),value:privacy.https ? win.caption("Защищено TLS") : win.caption("Нет подтверждения"),ok:privacy.https===true}) }
                        ResultRow { item: ({title:win.caption("Имя сайта"),detail:win.caption("В этом тесте HTTPS работает без ECH"),value:privacy.sni==="visible" ? win.caption("Видно при подключении") : win.caption("Не удалось проверить"),ok:false}) }
                        Body { visible: !privacy.https && !!privacyResult.reason; color: win.warning; text: win.caption(privacyResult.reason) || "" }
                        Body { text: win.caption("При прямом подключении провайдер видит IP сервера, время соединения и объём передачи. DNS-сервер знает запрошенное имя.") }
                    }
                }
                Box {
                    visible: checksPage.currentIndex===0
                    Heading { text: win.caption("Сравнение подключений") }
                    Body { text: win.caption("Проверка запускается через novpn и viavpn. Системный маршрут зависит от вашего VPN. Контрольный узел не заменяет сервер игры.") }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 9
                        Choice { id: targetBox; model: ["1.1.1.1","9.9.9.9","8.8.8.8"]; Layout.preferredWidth: 150; enabled: !tasks.compare }
                        Btn { text: tasks.compare ? win.caption("Идёт тест…") : win.caption("Сравнить пинг"); primary: true; enabled: !tasks.compare && installed
                            onClicked: { external.kind="ping"; external.open() } }
                        Btn { objectName: "externalIP"; text: win.caption("Внешний IP"); enabled: !tasks.compare && installed
                            onClicked: { external.kind="ip"; external.open() } }
                    }
                    ColumnLayout {
                        visible: !!compared.kind && !tasks.compare
                        Layout.fillWidth: true; spacing: 10
                        Divider {}
                        Body { text: win.caption("Последняя проверка  ·  ")+(compared.target || "") }
                        RowLayout {
                            Txt { text: win.caption("Напрямую"); color: win.mint; Layout.preferredWidth: 150 }
                            Body { text: win.caption(compared.direct) || ""; color: win.ink; font.weight: Font.DemiBold }
                        }
                        RowLayout {
                            Txt { text: win.caption("Как в системе"); color: win.sub; Layout.preferredWidth: 150 }
                            Body { text: win.caption(compared.regular) || ""; color: win.ink; font.weight: Font.DemiBold }
                        }
                    }
                }
                Box {
                    visible: checksPage.currentIndex===0
                    Heading { text: win.caption("Путь до конкретного адреса") }
                    Body { text: win.caption("Локальный запрос к ядру без отправки пакетов. Проверяет выбор интерфейса для IPv4 или IPv6, но не факт доставки.") }
                    RowLayout {
                        Layout.fillWidth: true
                        Field { id: dest; text: "1.1.1.1"; maximumLength: 64; onTextEdited: routeLabel=""
                            onAccepted: send("route",{target:text}) }
                        Btn { objectName: "inspectRoute"; text: win.caption("Проверить путь"); enabled: !!dest.text.trim() && !tasks.route
                            onClicked: send("route",{target:dest.text}) }
                    }
                    Body { visible: !!routeLabel; text: win.caption(routeLabel); font.weight: Font.DemiBold; color: win.ink }
                }
                Box {
                    visible: checksPage.currentIndex===2
                    objectName: "splitCard"
                    RowLayout {
                        Layout.fillWidth: true; spacing: 12
                        Heading { text: win.caption("Разделение DNS") }
                        Txt { text: splitResult.time || ""; color: win.sub; font.pixelSize: 12 }
                        BusyIndicator { visible: splitPending; running: visible; Layout.preferredWidth: 22; Layout.preferredHeight: 22 }
                        Btn {
                            objectName: "splitCheck"; primary: !splitPending
                            text: splitPending ? win.caption("Остановить") : splitResult.time ? win.caption("Сравнить снова") : win.caption("Сравнить выходы")
                            enabled: splitPending || (installed && !busy && !tasks.network && !tasks.connection && !dirty)
                            onClicked: if (splitPending) send("stopConnection"); else {
                                confirmSplit.device=net.direct||""
                                confirmSplit.route=net.regular||""
                                confirmSplit.open()
                            }
                        }
                    }
                    Body {
                        id: splitHeadline; objectName: "splitHeadline"
                        color: splitPending ? win.sub : splitResult.error || splitResult.severity==="error" ? win.danger :
                            splitResult.severity==="warning" ? win.warning : splitResult.severity==="ok" ? win.mint : win.sub
                        font.pixelSize: 14; font.weight: Font.Medium
                        text: !installed ? win.caption("Для проверки нужны работающие службы NoVPN.") :
                            dirty ? win.caption("Примените или сбросьте изменения сети.") :
                            splitPending ? win.caption("Проверяю шифрование и сравниваю адреса выхода…") :
                            splitResult.cancelled ? win.caption("Сравнение остановлено.") : win.caption(splitResult.error) || win.caption(splitResult.title) ||
                            win.caption("Включите VPN, чтобы сравнить два зашифрованных DNS-запроса.")
                    }
                    ColumnLayout {
                        visible: !dirty && installed
                        Layout.fillWidth: true; spacing: 10
                        Repeater {
                            model: splitResult.rows || []
                            delegate: ColumnLayout {
                                required property var modelData
                                Layout.fillWidth: true
                                Divider {}
                                ResultRow {
                                    item: ({title:modelData.title,detail:win.caption(modelData.path)+(modelData.device ? "  ·  "+modelData.device : ""),
                                        value:modelData.result,ok:modelData.status==="ok"})
                                }
                            }
                        }
                        Body {
                            visible: !!splitResult.reason || (!splitPending && !splitResult.time && !splitResult.error && !splitResult.cancelled)
                            text: win.caption(splitResult.reason) || win.caption("NoVPN проверит vk.ru напрямую, а example.com через VPN. Если оба запроса выйдут с одного адреса, вы увидите предупреждение.")
                        }
                        Body {
                            objectName: "splitScope"; visible: !!splitResult.action
                            text: win.caption(splitResult.action) || ""; font.pixelSize: 12
                        }
                        Divider { visible: !!splitResult.systemHint }
                        Body {
                            objectName: "splitSystem"; visible: !!splitResult.systemHint
                            color: splitResult.systemPolicy==="tunnel" || splitResult.systemPolicy==="wan" ? win.warning : win.sub
                            text: win.caption(splitResult.systemHint) || ""
                        }
                        Body {
                            objectName: "splitAdapter"; visible: !!splitResult.adapterHint
                            color: ["adapter","happ"].includes(splitResult.adapterPolicy) ? win.sub : win.warning
                            text: win.caption(splitResult.adapterHint) || ""
                        }
                    }
                }
                Box {
                    visible: checksPage.currentIndex===1 || checksPage.currentIndex===2
                    Heading { text: checksPage.currentIndex===1 ? win.caption("Состояние компонентов") : win.caption("Проверки на компьютере") }
                    Body { visible: checksPage.currentIndex===2 && !details.length; text: tasks.advanced ? win.caption("Проверяю службы и правила…") : win.caption("Данные недоступны") }
                    Repeater {
                        model: checksPage.currentIndex===1 ? net.rows : details
                        ColumnLayout {
                            required property var modelData
                            required property int index
                            Layout.fillWidth: true; spacing: 9
                            Divider { visible: index>0 }
                            ResultRow { item: modelData }
                        }
                    }
                    Body { visible: checksPage.currentIndex===2; text: win.caption("Обнаруженный туннель сам по себе не мешает NoVPN. Сверьте выходной интерфейс и проверьте доступность нужного сервера.") }
                }
            }

            PageScroll {
                visible: page===10
                Box {
                    RowLayout {
                        Layout.fillWidth: true; spacing: 12
                        Image { source: win.svg(symbols[9],win.blue); sourceSize: Qt.size(22,22) }
                        Heading { text: win.caption("Разделение трафика Steam") }
                        SteamSwitch { objectName: "joySettingsSwitch"; visible: !win.installerWindow }
                    }
                    Body { text: win.caption("Вход и магазин работают через VPN. Распознанные загрузки Steam идут напрямую. Для каждой игры можно выбрать маршрут.") }
                    Body { visible: win.installerWindow; objectName: "steamInstallHint"
                           text: localInstaller ? win.caption("Для включения установите эту версию NoVPN и откройте «Дополнительно» в установленном менеджере.") :
                                                  win.caption("Настройка доступна в установленном менеджере NoVPN в разделе «Дополнительно».") }
                    Body { visible: !win.installerWindow
                           text: win.caption("После включения или выключения разделения полностью выйдите из Steam и запустите его заново.") }
                    Divider {}
                    RowLayout {
                        visible: !win.installerWindow
                        Layout.fillWidth: true; spacing: 16
                        Body { objectName: "joySettingHint"; color: joyError || (inSession && !joyEnabled) ? win.warning : win.sub
                               text: win.caption(joyError) || joyHint }
                        Btn { text: win.caption("Настроить"); objectName: "openJoy"; flatStyle: true
                              symbol: symbols[5]; onClicked: page=9 }
                    }
                }
                Box {
                    RowLayout {
                        Layout.fillWidth: true; spacing: 12
                        Image { source: win.svg(symbols[7],win.blue); sourceSize: Qt.size(22,22) }
                        Heading { text: win.caption("Закрывать приложения перед обновлением"); wrapMode: Text.Wrap }
                        PreferenceSwitch {
                            objectName: "closeOnUpdate"; checked: prefs.closeOnUpdate===true
                            Accessible.name: win.caption("Закрывать приложения перед обновлением")
                            enabled: !busy && !tasks.updatePlan && !tasks.preference
                            onClicked: {
                                const selected=checked
                                checked=Qt.binding(function(){return win.prefs.closeOnUpdate===true})
                                send("preference",{key:"closeOnUpdate",value:selected})
                            }
                        }
                    }
                    Body { text: win.caption("NoVPN покажет список приложений с активными правилами и попросит подтвердить их закрытие. Сначала сохраните работу и завершите загрузки.") }
                    Body { color: win.ink; text: win.caption("Если за 30 секунд приложения не закроются, обновление остановится. После обновления запустите их вручную.") }
                }
            }
            PageScroll {
                id: networkScroll; objectName: "networkScroll"
                visible: page===4
                property bool dnsRequested: false
                onVisibleChanged: if (!visible) dnsRequested=false
                function showDns() {
                    // The hidden page has no section positions on first use.
                    if (!dnsRequested || !visible || dnsSection.y <= 0) return
                    const viewport = contentItem
                    const top = dnsSection.mapToItem(viewport.contentItem, 0, 0).y
                    viewport.contentY = Math.max(0, Math.min(top - 12, viewport.contentHeight - viewport.height))
                    dnsRequested=false
                }
                Box {
                    RowLayout {
                        Layout.fillWidth: true; spacing: 14
                        ColumnLayout {
                            Layout.fillWidth: true; spacing: 3
                            Heading { text: win.caption("Язык интерфейса · Language") }
                            Body { text: win.caption("Для этого пользователя. Сетевые службы продолжат работать.") }
                        }
                        Choice {
                            id: languageChoice; objectName: "languageChoice"
                            readonly property var codes: ["system", "ru", "en"]
                            model: [win.caption("Как в системе · System"), win.caption("Русский"), "English"]
                            currentIndex: Math.max(0, codes.indexOf(win.prefs.language))
                            Layout.preferredWidth: 221
                            Accessible.name: win.caption("Язык интерфейса · Language")
                            enabled: !busy
                            onActivated: function(i) {
                                send("preference", {key:"language", value:codes[i]})
                                currentIndex = Qt.binding(function() {
                                    return Math.max(0, codes.indexOf(win.prefs.language))
                                })
                            }
                        }
                    }
                }
                Alert { visible: !advanced; caution: true; message: win.caption("Для переключения адаптера и правил доменов обновите службы NoVPN.") }
                Btn { visible: localInstaller; text: installed ? win.caption("Обновить службы") : win.caption("Установить службы"); primary: true
                    enabled: serviceReady; onClicked: requestInstall({local:true}) }
                Box {
                    Heading { text: win.caption("Выход в интернет") }
                    Body { text: win.caption("NoVPN выбирает Ethernet или Wi-Fi с наименьшей метрикой. При равенстве сохраняется доступный текущий адаптер.") }
                    RowLayout {
                        Btn { text: win.caption("Автоматически"); enabled: advanced && !busy; selected: autoIface
                            onClicked: { autoIface=true; dirty=true } }
                        Btn { text: win.caption("Закрепить адаптер"); enabled: advanced && !busy; selected: !autoIface
                            onClicked: { autoIface=false; dirty=true } }
                        Choice {
                            id: adapterChoice
                            visible: !autoIface
                            enabled: advanced && !busy && count>0
                            model: config.interfaces; currentIndex: config.interfaces.indexOf(iface)
                            displayText: currentIndex>=0 ? currentText : win.caption("Выберите адаптер")
                            onActivated: function(i) { iface=config.interfaces[i]; dirty=true }
                        }
                    }
                    Body { text: win.caption("Сейчас используется ")+win.caption(net.iface)+win.caption(". Новые соединения получат обновлённый путь. Старым может потребоваться перезапуск приложения.") }
                }
                Box {
                    id: dnsSection; objectName: "adapterDnsSettings"
                    onYChanged: if (networkScroll.dnsRequested) Qt.callLater(networkScroll.showDns)
                    RowLayout {
                        Layout.fillWidth: true
                        Heading { text: win.caption("Защищённый DNS") }
                        Txt {
                            objectName: "adapterDnsStatus"
                            text: adapterDnsEdited ? (adapterDnsTls ? win.caption("Будет включён") : win.caption("Будет выключен")) :
                                legacyDns ? win.caption("Только приложения") : adapterDnsTls ? (net.dnsOk && net.adapterDnsTls ? win.caption("Включён") : win.caption("Нужна проверка")) : win.caption("Выключен")
                            color: adapterDnsEdited || legacyDns || (adapterDnsTls && !(net.dnsOk && net.adapterDnsTls)) ? win.warning : adapterDnsTls ? win.mint : win.sub
                            font.weight: Font.Medium
                        }
                        DnsToggle {
                            objectName: "adapterDnsSwitch"; checked: adapterDnsTls; Accessible.name: win.caption("Защищённый DNS")
                            enabled: canEditDns
                            onClicked: { adapterDnsTls=checked; if (!checked) happDns=false; editDns() }
                        }
                    }
                    RowLayout {
                        visible: !!config.canHappDns || !!config.happDns
                        enabled: canEditDns && !!config.canHappDns
                        Btn {
                            objectName: "dnsAutoMode"; text: win.caption("Авто"); selected: autoDns
                            Accessible.name: win.caption("Авто. Шифровать только прямой DNS")
                            Accessible.checkable: true; Accessible.checked: selected
                            onClicked: { adapterDnsTls=true; happDns=false; editDns() }
                        }
                        Btn {
                            objectName: "happDnsSwitch"; text: win.caption("Разделять по доменам"); selected: happDns
                            Accessible.name: win.caption("Разделять защищённый DNS по доменам")
                            Accessible.checkable: true; Accessible.checked: selected
                            onClicked: { adapterDnsTls=true; happDns=true; editDns() }
                        }
                    }
                    Body {
                        objectName: "dnsAutoPolicy"; visible: !happDns
                        text: win.caption("В режиме «Авто» NoVPN шифрует прямой DNS через Ethernet или Wi-Fi. Запросами в туннеле управляет VPN. Когда он отключается, защита срабатывает сразу после возврата на прямой маршрут.")
                    }
                    Body {
                        visible: autoDns && happCount>0
                        text: win.caption("Список доменов сохранится. В режиме «Авто» он не применяется.")
                    }
                    Body {
                        objectName: "dnsUpstreamPolicy"
                        text: (win.dnsReserveHint ?
                            win.caption("Защищённый DNS работает через Cloudflare. ")+win.dnsReserveHint+
                            win.caption(" Через минуту при следующем запросе NoVPN снова попробует основные адреса. ") :
                            win.caption("Основные адреса Cloudflare — 1.1.1.1 и 1.0.0.1. "))+win.caption("Фоновых проверок нет.")
                    }
                    Body { text: win.caption("Передача по TLS защищает обычные запросы на порт 53. Маршруты сайтов и собственный защищённый DNS программ сохраняются.") }
                    Body {
                        objectName: "adapterDnsState"
                        text: !config.canAdapterDns ? win.caption("Для этой функции обновите системные службы NoVPN.") :
                            config.dnsNeedsMark ? win.caption("Для шифрования DNS нужна маркировка BPF.") :
                            adapterDnsEdited || happEdited ? win.caption("Нажмите «Применить к сети». Сейчас ")+(config.happDns ? win.caption("действует разделение по доменам.") : config.adapterDnsTls ? win.caption("включён режим «Авто».") : win.caption("защита адаптера выключена.")) :
                            legacyDns ? win.caption("Старая настройка пока защищает только приложения с прямым правилом. Включите защиту, чтобы охватить все запросы на адаптере.") :
                            adapterDnsTls && !(net.dnsOk && net.adapterDnsTls) ? win.caption("Проверьте службу DNS в диагностике.") :
                            adapterDnsTls ? win.caption("При сбое открытый DNS блокируется. Локальные имена могут стать недоступны.") : ""
                        visible: !!text
                        color: adapterDnsTls && net.dnsOk && net.adapterDnsTls && !adapterDnsEdited && !happEdited ? win.sub : win.warning
                    }
                }
                Box {
                    objectName: "happDnsSettings"
                    visible: happDns
                    RowLayout {
                        Layout.fillWidth: true
                        Heading { text: win.caption("Разделение DNS") }
                        Txt {
                            objectName: "happDnsStatus"
                            text: happEdited ? win.caption("Есть правки") : !happDns ? win.caption("Выключено") :
                                !net.dnsOk || !net.happDns || happState==="unknown" ? win.caption("Проверьте сеть") :
                                happState==="sing-box" ? "sing-box" : happState==="happ" ? "Happ" :
                                happState==="awg-go" ? "AmneziaWG-Go" : happState==="amneziawg" ? "AmneziaWG" :
                                happState==="online" ? win.caption("Туннель поднят") : happState==="offline" ? win.caption("VPN отключён") : win.caption("Проверьте сеть")
                            color: happEdited || (happDns && (!net.dnsOk || !net.happDns || happState==="unknown")) ? win.warning :
                                happDns ? win.mint : win.sub
                            font.weight: Font.Medium
                        }
                    }
                    Body {
                        text: win.caption("DNS прямых приложений и доменов из списка идёт напрямую. Остальные запросы идут через активный туннель Happ, sing-box или AmneziaWG. Оба пути используют TLS.")
                    }
                    Body {
                        objectName: "happPolicy"
                        text: !config.canHappDns ? win.caption("Обновите системные службы для изменения разделения.") :
                            happState==="unknown" && net.happDns ? win.caption("Не удалось выбрать туннель. Проверьте, что активен один поддерживаемый VPN. Прямые правила продолжают работать.") :
                            win.caption("Без туннеля все обычные DNS-запросы идут напрямую с шифрованием. Если туннель не отвечает или их несколько, запросы для VPN останавливаются.")
                        color: !config.canHappDns || (happDns && happState==="unknown") ? win.warning : win.sub
                    }
                    RowLayout {
                        visible: happDns
                        Layout.fillWidth: true
                        Btn {
                            objectName: "happImport"; text: tasks.happImport ? win.caption("Чтение…") : win.caption("Взять из Happ")
                            enabled: advanced && !!config.canHappDns && !tasks.happImport && !busy
                            onClicked: send("happImport")
                        }
                        Btn {
                            objectName: "happVk"; text: win.caption("Добавить ВК")
                            enabled: advanced && !!config.canHappDns && !tasks.happImport && !busy
                            onClicked: {
                                let rules = (happDirect.toLowerCase().match(/[^,\s]+/g) || [])
                                for (let d of ["vk.ru","vk.com","userapi.com","vk.me","vk-cdn.net","vkvideo.ru","vk-portal.net"]) {
                                    if (!rules.some(k => k===d || d.endsWith("."+k))) rules.push(d)
                                }
                                happInput.text=rules.join(" ")
                            }
                        }
                        Item { Layout.fillWidth: true }
                        Txt { objectName: "happCount"; text: win.caption("Правил — ")+happCount; color: happCount>4096 ? win.warning : win.sub }
                    }
                    Body {
                        objectName: "happImportNote"; visible: happDns && !!happNote
                        text: win.caption(happNote); color: win.mint
                    }
                    ScrollView {
                        id: happView; visible: happDns
                        Layout.fillWidth: true; Layout.preferredHeight: 116
                        clip: true; contentWidth: availableWidth
                        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
                        TextArea {
                            id: happInput; objectName: "happDirect"; wrapMode: Text.Wrap
                            Accessible.name: win.caption("Прямые домены DNS")
                            padding: 11; rightPadding: 20; font.pixelSize: 14
                            enabled: advanced && !!config.canHappDns && !tasks.happImport && !busy
                            placeholderText: win.caption("Прямые домены через пробел, например vk.ru и full:example.org")
                            color: win.ink; placeholderTextColor: win.sub
                            background: Rectangle { radius: 8; color: win.paper; border.color: happInput.activeFocus ? win.blue : win.line }
                            onTextChanged: if (!loadingDraft) { happDirect=text; happNote=""; editDns() }
                        }
                    }
                    Body {
                        visible: happDns && !happCount; color: win.warning
                        text: win.caption("Список пуст. Добавьте домены или возьмите их из Happ. При активном VPN прямой DNS останется только у приложений с прямым правилом.")
                    }
                    Body {
                        visible: happDns
                        text: win.caption("Домен включает поддомены. Для одного имени укажите full:example.org. Исключения по доменам ниже имеют приоритет для обычного DNS.")
                    }
                    Body {
                        visible: happDns
                        text: win.caption("«Взять из Happ» заменяет список копией доменных правил. После смены профиля обновите её. Правила по IP не переносятся, потому что до ответа DNS адрес ещё неизвестен.")
                    }
                }
                Box {
                    Heading { text: win.caption("Исключения по доменам") }
                    Body { text: win.caption("Адреса этих доменов пойдут по основной таблице маршрутов, даже для приложений NoVPN. Они могут пройти через VPN. Изменение затронет и другие сайты на тех же IP.") }
                    TextArea {
                        id: domainInput; objectName: "domains"; Layout.fillWidth: true; Layout.preferredHeight: Math.min(160,Math.max(85,implicitHeight))
                        wrapMode: Text.Wrap; clip: true; padding: 11; font.pixelSize: 14
                        placeholderText: win.caption("Например, video.example.org и другие имена через пробел")
                        enabled: advanced && !busy; color: win.ink; placeholderTextColor: win.sub
                        background: Rectangle { radius: 8; color: win.paper; border.color: domainInput.activeFocus ? win.blue : win.line }
                        onTextChanged: if (!loadingDraft) { domainList=text; dirty=true }
                    }
                    Body { text: win.caption("До 32 полных имён без https:// и звёздочек. Адреса запрашиваются через системный DNS примерно каждые пять минут.") }
                    Repeater {
                        model: config.records
                        ResultRow { required property var modelData; item: ({title:modelData.title,detail:modelData.detail,
                            value:modelData.stale ? win.caption("Ожидает DNS") : win.caption("Актуально"),ok:!modelData.stale}) }
                    }
                }
            }
            RowLayout {
                visible: page===4 && (advanced || dirty)
                Layout.fillWidth: true; Layout.leftMargin: 27; Layout.rightMargin: 27
                Layout.topMargin: 10; Layout.bottomMargin: 16; spacing: 10
                Item { Layout.fillWidth: true }
                Btn { objectName: "resetDraft"; text: win.caption("Сбросить правки"); enabled: dirty && !busy && !tasks.happImport; onClicked: setDraft(config,false) }
                Btn { objectName: "configure"; text: win.caption("Применить к сети"); primary: true; enabled: advanced && dirty && !busy && !tasks.connection && !tasks.happImport && (config.canHappDns || !happEdited) && (config.canAdapterDns || !adapterDnsEdited) && (autoIface || config.interfaces.includes(iface))
                    onClicked: confirmNetwork.open() }
            }

            PageScroll {
                visible: page===5
                Box {
                    Heading { text: win.caption("Профили запуска") }
                    Body { text: win.caption("Выбор профиля покажет все изменения до применения. Профиль хранит режимы приложений, DNS и игр.") }
                    Repeater {
                        model: profiles
                        ColumnLayout {
                            required property var modelData
                            Layout.fillWidth: true; spacing: 10
                            Divider {}
                            RowLayout {
                                Layout.fillWidth: true; spacing: 9
                                ColumnLayout {
                                    Layout.fillWidth: true; Layout.preferredWidth: 1; spacing: 4
                                    Txt { text: win.appTitle(modelData); font.pixelSize: 15; font.weight: Font.DemiBold; Layout.fillWidth: true }
                                    Body { text: win.caption(modelData.detail) }
                                }
                                Btn { text: win.caption("Удалить"); flatStyle: true; visible: !modelData.builtin; enabled: !busy && !pending
                                    onClicked: { deleteProfile.profile=modelData.title; deleteProfile.open() } }
                                Btn { objectName: "profile-"+modelData.title; text: win.caption("Выбрать"); enabled: !busy && !pending && installed; onClicked: send("profile",{name:modelData.title}) }
                            }
                        }
                    }
                    Divider {}
                    RowLayout {
                        Layout.fillWidth: true
                        Field { id: profileInput; objectName: "profileName"; placeholderText: win.caption("Название нового профиля"); maximumLength: 48 }
                        Btn { objectName: "saveProfile"; text: win.caption("Сохранить набор"); symbol: plus; primary: true; enabled: !!profileInput.text.trim() && !busy && !restoring
                            onClicked: { send("save",{name:profileInput.text.trim(),changes:changes}); profileInput.text="" } }
                    }
                    Body { visible: pending; text: win.caption("В новый профиль войдут и несохранённые изменения. Чтобы загрузить другой набор, сначала сохраните или отмените правки.") }
                }
                Box {
                    Heading { text: win.caption("Резервные копии") }
                    Body { visible: dirty; text: win.caption("Чтобы восстановить копию, сначала примените или сбросьте изменения в разделе «Настройки»."); color: win.warning }
                    Body { text: win.caption("NoVPN хранит 20 последних копий. Экспорт включает действующие правила, профили и параметры сети. Сетевые настройки применяются отдельно.") }
                    RowLayout {
                        Btn { text: win.caption("Экспорт JSON"); enabled: !busy && !pending; onClicked: send("export") }
                        Btn { text: win.caption("Восстановить из файла"); enabled: !busy && !pending && !dirty && installed; onClicked: send("restore") }
                    }
                    Repeater {
                        model: copies
                        ColumnLayout {
                            required property var modelData
                            Layout.fillWidth: true; spacing: 10
                            Divider {}
                            RowLayout {
                                Layout.fillWidth: true
                                ColumnLayout {
                                    Layout.fillWidth: true
                                    Txt { text: win.caption(modelData.title); font.weight: Font.Medium }
                                    Body { text: win.caption(modelData.detail) }
                                }
                                Btn { objectName: "restoreCopy"; text: win.caption("Восстановить"); enabled: !busy && !pending && !dirty && installed; onClicked: send("restore",{key:modelData.key}) }
                            }
                        }
                    }
                }
            }

            ColumnLayout {
                visible: page===6; Layout.fillHeight: true; Layout.fillWidth: true
                Layout.leftMargin: 27; Layout.rightMargin: 27; spacing: 12
                RowLayout {
                    Btn { text: win.caption("События приложения"); selected: !systemEvents; onClicked: systemEvents=false }
                    Btn { text: win.caption("Системные службы"); selected: systemEvents; onClicked: systemEvents=true }
                }
                ListView {
                    id: logs; Layout.fillWidth: true; Layout.fillHeight: true; clip: true
                    ScrollBar.vertical: ScrollBar {}
                    model: systemEvents ? systemLog : entries
                    delegate: ColumnLayout {
                        required property var modelData
                        width: logs.width-15; spacing: 6
                        Txt { text: modelData.detail; Layout.topMargin: 8; color: win.sub; font.pixelSize: 12 }
                        Body { text: systemEvents ? modelData.title : win.caption(modelData.title); color: win.ink; font.family: systemEvents ? "monospace" : win.font.family }
                        Divider { Layout.topMargin: 8 }
                    }
                    Body { visible: logs.count===0; anchors.centerIn: parent
                        text: tasks.journal ? win.caption("Загрузка…") : systemEvents ? win.caption("Нет доступных записей служб NoVPN") : win.caption("Событий пока нет") }
                }
                Body { text: systemEvents ? win.caption("До 60 записей из journalctl с правами текущего пользователя.") : win.caption("До 150 локальных записей. Журнал не отправляется в GitHub.") }
            }

            PageScroll {
                id: joyPage; objectName: "joyPage"; visible: page===9
                Box {
                    visible: !joyEnabled && !inSession
                    RowLayout {
                        Layout.fillWidth: true; spacing: 10
                        Image { source: win.svg(symbols[9],win.blue); sourceSize: Qt.size(22,22) }
                        Heading { text: win.caption("Разделение трафика Steam") }
                    }
                    Body { text: joyUnavailable ? joyHint : joyBackend ? win.caption("Включите разделение и откройте Steam обычным способом. Правила сохранятся после закрытия окна.") : win.caption("Включите переключатель вверху, чтобы запускать Steam из NoVPN. Вход и магазин пойдут через VPN, а загрузки SteamPipe — напрямую.") }
                    Body { text: win.caption("Для каждой игры можно выбрать свой маршрут. NoVPN запомнит его и после перезагрузки.") }
                    Body { visible: !!joyError; text: win.caption(joyError); color: win.warning }
                }
                Box {
                    objectName: "downloadBox"
                    visible: win.integratedBuild && !win.installerWindow
                    RowLayout {
                        Layout.fillWidth: true; spacing: 10
                        Heading { text: win.caption("Серверы загрузки Steam"); wrapMode: Text.Wrap }
                        Btn {
                            objectName: "downloadCheck"
                            text: checkingDownloads ? win.caption("Проверяем…") : joyDownloads.time || choiceUntil ? win.caption("Проверить ещё раз") : win.caption("Проверить напрямую")
                            enabled: win.canCheckDownloads
                            primary: !joyDownloads.time
                            Accessible.description: win.caption("Проверить доступность серверов Steam напрямую по HTTPS. Разделение включать не обязательно.")
                            onClicked: win.checkDownloads()
                        }
                    }
                    RowLayout {
                        visible: !!joyDownloads.time; Layout.fillWidth: true; spacing: 8
                        Rectangle {
                            width: 8; height: 8; radius: 4
                            color: joyDownloads.state==="saved" && joyDownloads.available===joyDownloads.servers ? win.mint : win.warning
                        }
                        Body {
                            objectName: "downloadSummary"; color: win.ink; font.weight: Font.Medium
                            text: !joyDownloads.time ? "" : (win.caption("Серверы  ") + joyDownloads.available + win.caption(" из ") + joyDownloads.servers +
                                (joyDownloads.tested ? win.caption("   ·   IP-адреса  ") + joyDownloads.passed + win.caption(" из ") + joyDownloads.tested : "") +
                                "   ·   " + joyDownloads.time)
                        }
                        Btn {
                            objectName: "downloadExpand"; flatStyle: true
                            text: downloadDetails ? win.caption("Свернуть") : win.caption("Подробнее")
                            symbol: downloadDetails ? "M5 15l7-7 7 7" : "M5 9l7 7 7-7"
                            onClicked: downloadDetails=!downloadDetails
                        }
                    }
                    Body {
                        objectName: "downloadMessage"; text: win.downloadMessage()
                        color: joyDownloads.error || (joyDownloads.time && !["saved","reset"].includes(joyDownloads.state)) ? win.warning : win.sub
                    }
                    RowLayout {
                        visible: !!choiceUntil && !checkingDownloads
                        Layout.fillWidth: true; spacing: 8
                        Body { objectName: "downloadUntil"; text: win.caption("Приоритет до ") + choiceUntil; color: win.mint }
                        Btn {
                            objectName: "downloadForget"; flatStyle: true
                            text: tasks.joyForget ? win.caption("Сбрасываем…") : win.caption("Вернуть порядок DNS")
                            enabled: win.canCheckDownloads
                            Accessible.description: win.caption("Забыть выбор адресов без новой проверки и без перезапуска Steam.")
                            onClicked: win.send("joyForget", {confirmed:true})
                        }
                    }
                    Body {
                        objectName: "downloadSource"
                        visible: !!joyDownloads.time && !joyDownloads.examples
                        color: win.ink
                        text: joyDownloads.source==="directory" ? win.caption("Список из каталога Valve · получен через VPN") : win.caption("Серверы из журнала загрузок Steam")
                    }
                    Body {
                        objectName: "downloadExamples"; visible: !!joyDownloads.examples
                        text: win.caption("В журнале нет загрузок. Проверены два встроенных примера Steam.")
                    }
                    ColumnLayout {
                        visible: !!joyDownloads.time && downloadDetails
                        Layout.fillWidth: true; spacing: 9
                        Divider {}
                        Body {
                            text: (joyDownloads.via==="vpn" ? win.caption("DNS через VPN") : win.caption("Прямой DNS по TLS")) +
                                  win.caption("   ·   Проверка серверов напрямую по HTTPS. Время включает проверку сертификата и ответ.")
                        }
                        Repeater {
                            model: downloadDetails ? joyDownloads.rows || [] : []
                            delegate: ColumnLayout {
                                required property var modelData
                                required property int index
                                id: downloadRow
                                objectName: "downloadRow-" + index
                                Layout.fillWidth: true; spacing: 5
                                Body {
                                    visible: downloadRow.index===0 ||
                                             win.joyDownloads.rows?.[downloadRow.index-1]?.host!==downloadRow.modelData.host
                                    text: downloadRow.modelData.host; color: win.ink
                                    font.weight: Font.Medium; wrapMode: Text.WrapAnywhere
                                    Layout.topMargin: downloadRow.index>0 ? 5 : 0
                                }
                                RowLayout {
                                    Layout.fillWidth: true; spacing: 12
                                    Body { text: downloadRow.modelData.address || win.caption("Запрос IPv4") }
                                    Body {
                                        Layout.preferredWidth: 165; Layout.fillWidth: false
                                        horizontalAlignment: Text.AlignRight
                                        text: downloadRow.modelData.ok && ["expired","reset","changed"].includes(joyDownloads.state) ?
                                            win.caption("Был доступен") : win.caption(downloadRow.modelData.label)
                                        color: downloadRow.modelData.ok ? win.mint : win.warning
                                    }
                                    Txt {
                                        Layout.preferredWidth: 77; horizontalAlignment: Text.AlignRight
                                        text: win.caption(downloadRow.modelData.elapsed) || "—"; font.pixelSize: 13; color: win.sub
                                    }
                                }
                            }
                        }
                    }
                }
                Box {
                    visible: joyEnabled || inSession
                    inset: 18
                    RowLayout {
                        Layout.fillWidth: true; spacing: 10
                        Rectangle {
                            width: 9; height: 9; radius: 5
                            color: joyWorking || tasks.joyPlan ? win.blue :
                                   inSession || joyAutomatic || (!joyBackend && joy.canStart && (!joyTest.time || joyTest.online)) ? win.mint : win.warning
                        }
                        Heading { objectName: "joyStatus"; text: joyStatus() }
                        Btn {
                            objectName: "joyCheck"; visible: !inSession && !joyBackend
                            text: win.caption("Проверить связь"); symbol: win.width>=1010 ? symbols[3] : ""
                            enabled: joyReady && !!joy.canTest
                            onClicked: joyApprove(false)
                        }
                        Btn {
                            objectName: "joyStart"; visible: !inSession && !joyBackend
                            text: win.caption("Запустить Steam"); symbol: win.width>=1010 ? "M6 4l13 8L6 20z" : ""
                            primary: true; enabled: joyReady && !!joy.canStart
                            onClicked: joyApprove(true)
                        }
                        Btn {
                            objectName: "joyTraffic"; visible: inSession
                            text: win.caption("Активность"); symbol: symbols[2]
                            onClicked: { scope=""; page=2 }
                        }
                    }
                    Body {
                        visible: !!text; objectName: "joyMessage"
                        text: (pending || dirty) ? win.caption("Сначала сохраните или отмените изменения в NoVPN.") :
                              tasks.joySet ? win.caption("Сохраняем настройку…") :
                              checkingDownloads ? win.caption("Правила Steam во время проверки сохраняются.") :
                              joyWorking ? win.caption("Временная сеть не меняет системные маршруты. Дождитесь окончания проверки.") :
                              win.caption(joy.message) || ""
                        color: inSession || joyWorking ? win.sub : win.warning
                    }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 10
                        Repeater {
                            model: [win.caption("Вход и магазин"),win.caption("Загрузки Steam"),win.caption("DNS сеанса")]
                            Rectangle {
                                id: tile
                                required property int index
                                required property string modelData
                                Layout.fillWidth: true; Layout.preferredWidth: 1
                                implicitHeight: 91; radius: 9; color: win.side
                                readonly property bool direct: index===1
                                readonly property color accent: direct ? win.mint : win.blue
                                ColumnLayout {
                                    anchors.fill: parent; anchors.margins: 13; spacing: 3
                                    Txt { text: tile.modelData; font.pixelSize: 13; color: win.sub; Layout.fillWidth: true }
                                    RowLayout {
                                        Layout.fillWidth: true; spacing: 7
                                        Image {
                                            source: win.svg(tile.direct ? "M5 19L19 5M7 5h12v12" :
                                                            "M12 2l8 3v6q0 7-8 11-8-4-8-11V5z M8 11l3 3 5-6",tile.accent)
                                            sourceSize: Qt.size(19,19)
                                        }
                                        Txt {
                                            Layout.fillWidth: true; font.weight: Font.DemiBold
                                            font.pixelSize: 17; color: tile.accent
                                            text: tile.direct ? win.caption("Напрямую") : win.caption("Через VPN")
                                        }
                                    }
                                    Txt {
                                        Layout.fillWidth: true; font.pixelSize: 12; color: win.sub
                                        text: tile.direct ? ((joy.wan ? joy.wan+" · " : "")+win.caption("только SteamPipe")) :
                                              tile.index===2 ? (joyBackend ? win.caption("DNS клиента Steam") : win.caption("Для клиента и игр")) : joy.vpn || win.caption("Нужен туннель TUN")
                                    }
                                }
                            }
                        }
                    }
                    Body {
                        visible: !inSession && !joyTest.time && !joyError && !joyWorking
                        text: joyBackend ? win.caption("Это план для обычного запуска Steam. Работающий клиент сохранит свои маршруты до выхода.") :
                              win.caption("Это план маршрутов. Кнопка «Проверить связь» покажет результат отдельных запросов.")
                    }
                    Body {
                        visible: !!joyError; text: joyError; color: win.warning; objectName: "win.caption(joyError)"
                    }
                    RowLayout {
                        visible: !!joyTest.time && !inSession; Layout.fillWidth: true
                        Txt {
                            objectName: "joyTestSummary"
                            text: (joyAll ? win.caption("Оба маршрута подтверждены") : !joyTest.online ? win.caption("Вход через VPN не подтверждён") :
                                   !directTested ? win.caption("Прямой маршрут загрузки не подтверждён") :
                                   !storeTested ? win.caption("Магазин не ответил штатно") : win.caption("Нет подтверждения DNS через VPN"))+
                                   (joyTest.time ? "  ·  "+joyTest.time : "")
                            color: joyAll ? win.mint : win.warning; font.weight: Font.Medium; Layout.fillWidth: true
                        }
                        Btn {
                            objectName: "joyMore"; text: joyDetails ? win.caption("Свернуть") : win.caption("Подробнее")
                            symbol: joyDetails ? "M5 15l7-7 7 7" : "M5 9l7 7 7-7"; flatStyle: true
                            onClicked: joyDetails=!joyDetails
                        }
                    }
                    Body {
                        visible: !!joyTest.time && !inSession && !joyAll
                        objectName: "joyAdvice"; color: win.warning
                        text: !(joyTest.attempts || []).length && !joyTest.paths?.vpn ?
                              win.caption("Проверка прервалась. Проверьте сеть и повторите попытку.") :
                              !dnsTested ? win.caption("Не удалось подтвердить ответы DNS. Проверьте настройки туннеля и повторите тест.") :
                              joyTest.limited ? win.caption("Сервер входа не подтвердил соединение за 8 секунд. Повторите проверку, когда связь восстановится.") :
                              !joyTest.online ? win.caption("Перед запуском связь проверяется повторно. Без ответа WebSocket клиент не откроется.") :
                              !directTested ? win.caption("Сервер входа ответил. Связь с узлами загрузки не подтверждена. Проверьте прямой маршрут.") :
                              win.caption("Вход работает независимо от магазина. Попробуйте проверить связь ещё раз позднее.")
                    }
                    ColumnLayout {
                        visible: !!joyTest.time && !inSession && joyDetails
                        Layout.fillWidth: true; spacing: 10
                        Divider {}
                        Repeater {
                            model: joyTest.attempts || []
                            RowLayout {
                                required property var modelData
                                Layout.fillWidth: true
                                Txt { text: probeName(modelData.key); font.weight: Font.Medium; Layout.fillWidth: true }
                                Txt {
                                    Layout.preferredWidth: 108; font.pixelSize: 13
                                    text: modelData.path==="vpn" ? "VPN" : win.caption("Напрямую")
                                    color: modelData.path==="vpn" ? win.blue : win.mint
                                }
                                Txt {
                                    text: probeText(modelData); font.pixelSize: 13
                                    color: /^[123][0-9]{2}$/.test(modelData.code) ? win.ink : win.warning
                                    Layout.preferredWidth: 265; horizontalAlignment: Text.AlignRight
                                }
                            }
                        }
                        Body {
                            visible: !(joyTest.attempts || []).length; color: win.warning
                            text: win.caption("Нет ответов. Проверьте DNS, VPN и доступность серверов Steam.")
                        }
                        Divider {}
                        Body {
                            objectName: "joyProof"
                            text: "VPN   "+probeBytes("vpn")+win.caption("       ·       Напрямую   ")+probeBytes("direct")
                        }
                        Body {
                            objectName: "joyDNS"
                            text: win.caption("DNS через VPN   ")+probeBytes("dns")+(dnsTested ? "" : win.caption("   ·   Нет подтверждённого ответа"))
                            color: dnsTested ? win.sub : win.warning
                        }
                        Body {
                            text: win.caption("Байты относятся к этой проверке. DNS учтён отдельно. Время запроса включает установление связи и ответ сервера.")
                        }
                    }
                    ColumnLayout {
                        visible: inSession; spacing: 9; Layout.fillWidth: true
                        Divider {}
                        Body {
                            visible: !joyMeter.length
                            text: win.caption("Ожидаем показания счётчиков сеанса…")
                        }
                        Repeater {
                            model: joyMeter
                            RowLayout {
                                required property var modelData
                                Layout.fillWidth: true
                                Txt { text: win.caption(modelData.title); font.weight: Font.Medium; Layout.fillWidth: true }
                                Txt {
                                    text: win.caption(modelData.splitLabel); color: modelData.measured ? win.ink : win.sub
                                    font.pixelSize: 13; Layout.maximumWidth: win.width-532
                                }
                            }
                        }
                        Body {
                            objectName: "joyUnconfirmed"; visible: Object.values(joyDecisions).includes("unconfirmed")
                            color: win.warning
                            text: win.caption("Не все контрольные запросы прошли. Для отмеченных игр сохранён исходный маршрут. Связь с игровым сервером ещё не подтверждена.")
                        }
                        Body { text: win.caption("Скорость суммируется по группам. Маршрут игры закрепляется до выхода из игры и её лаунчера.") }
                    }
                }
                Box {
                    visible: inSession || (joyEnabled && joyAutomatic)
                    objectName: "joyProtectionBox"
                    RowLayout {
                        Layout.fillWidth: true; spacing: 10
                        Heading { text: win.caption("Статистика защиты") }
                        Txt {
                            objectName: "joyStatsTime"; visible: !!joyProtection
                            color: win.sub; font.pixelSize: 13
                            text: inSession ? win.caption("Текущий сеанс") : win.caption("Обновлено в ") + joyStatsTime
                        }
                    }
                    Body {
                        visible: !joyProtection; objectName: "joyNoStats"
                        text: win.caption("Нет данных счётчиков. Проверьте состояние разделения Steam.")
                    }
                    GridLayout {
                        visible: !!joyProtection
                        Layout.fillWidth: true; columns: 3; columnSpacing: 14; rowSpacing: 8
                        Body { text: win.caption("Исходящие пакеты") }
                        Body { text: win.caption("Остановлено"); horizontalAlignment: Text.AlignRight }
                        Body { text: win.caption("Пропущено в VPN"); horizontalAlignment: Text.AlignRight }
                        Txt {
                            objectName: "joyDiscovery"; Layout.fillWidth: true
                            Layout.preferredWidth: 225; wrapMode: Text.Wrap; elide: Text.ElideNone
                            text: win.caption("Поиск устройств (SSDP)"); font.weight: Font.Medium
                        }
                        Body {
                            objectName: "joyDiscoveryBlocked"; horizontalAlignment: Text.AlignRight
                            text: win.caption(joyProtection?.blocked) || ""; color: win.ink; wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                        }
                        Body {
                            objectName: "joyDiscoveryVPN"; horizontalAlignment: Text.AlignRight
                            text: win.caption(joyProtection?.vpn) || ""; color: win.ink; wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                        }
                        Txt { text: win.caption("Другие блокировки"); Layout.fillWidth: true; font.weight: Font.Medium }
                        Body {
                            objectName: "joyOtherBlocked"; horizontalAlignment: Text.AlignRight
                            text: win.caption(joyProtection?.other) || ""; color: win.ink; wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                        }
                        Body { text: "—"; horizontalAlignment: Text.AlignRight }
                        Repeater {
                            model: joyProtection?.reasons || []
                            delegate: RowLayout {
                                required property var modelData
                                required property int index
                                Layout.row: 3 + index
                                Layout.column: 0
                                Layout.columnSpan: 2
                                Layout.fillWidth: true
                                spacing: 14
                                Body {
                                    objectName: "joyDropReason-" + index
                                    text: win.caption(modelData.text)
                                    Layout.leftMargin: 14
                                    Layout.preferredWidth: 230
                                    wrapMode: Text.Wrap
                                }
                                Body {
                                    objectName: "joyDropCount-" + index
                                    text: win.caption(modelData.value)
                                    Layout.preferredWidth: 175
                                    horizontalAlignment: Text.AlignRight
                                    wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                                }
                            }
                        }
                    }
                    Body {
                        objectName: "joyIpv6Note"
                        visible: !!joyProtection?.hasIpv6
                        text: win.caption("Разделение Steam работает по IPv4. NoVPN останавливает внешний трафик IPv6 до отправки, даже если маршрут ведёт в VPN.")
                    }
                    Body {
                        objectName: "joyReasonsMissing"
                        visible: !inSession && !!joyProtection?.hasOther && !joyProtection?.reasons?.length
                        text: win.caption("Сейчас доступны только итоги. Чтобы проверить причины ещё раз, нажмите «Обновить».")
                    }
                    Body {
                        visible: !!joyProtection
                        text: win.caption("Считаются пакеты, включая повторные попытки.") +
                              (inSession ? "" : win.caption(" Счётчики сбрасываются при пересоздании правил."))
                    }
                }
                Box {
                    visible: joyEnabled || inSession
                    RowLayout {
                        Layout.fillWidth: true; spacing: 11
                        Heading { text: inSession ? win.caption("Игры в сеансе") : win.caption("Маршруты игр") }
                        Txt {
                            visible: joyCount>0; font.pixelSize: 13; color: win.blue
                            text: win.caption("Выбрано: ")+joyCount
                        }
                        Btn {
                            visible: joyCount>0 && !inSession; objectName: "joyReset"
                            text: win.caption("Сбросить"); enabled: !busy && !tasks.joyPlan
                            flatStyle: true; onClicked: clearGamePrefs.open()
                        }
                        Field {
                            id: joySearch; objectName: "joySearch"
                            Layout.fillWidth: false; Layout.preferredWidth: win.width<1020 ? 173 : 237
                            placeholderText: win.caption("Игра или AppID"); leftPadding: 36; rightPadding: 26
                            onTextChanged: joyLimit=12
                            Image { x: 11; y: 11; sourceSize: Qt.size(18,18); source: win.svg("M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0m-2 5 6 6",win.sub) }
                            ToolButton {
                                anchors.right: parent.right; anchors.verticalCenter: parent.verticalCenter
                                visible: !!joySearch.text; width: 31; height: 31; onClicked: joySearch.clear()
                                icon.source: win.svg(cross,win.sub); Accessible.name: win.caption("Очистить поиск")
                            }
                        }
                    }
                    Body {
                        text: inSession ? win.caption("Изменить выбор можно после выхода из Steam. «Сейчас» обозначает активную группу игры.") :
                              win.caption("Выбор сохраняется автоматически. Правила ViaVPN имеют приоритет.")
                    }
                    Repeater {
                        model: page===9 ? joyGames.slice(0,joyLimit) : []
                        ColumnLayout {
                            id: gameRow; required property var modelData
                            property var route: joy.games[modelData.key]
                            property string pinned: joyPinned[modelData.key] || ""
                            property string wanted: joyChoices[modelData.key] || ""
                            property string decision: joyDecisions[modelData.key] || ""
                            Layout.fillWidth: true; spacing: 9
                            Divider {}
                            RowLayout {
                                Layout.fillWidth: true; spacing: 13; Layout.topMargin: 1; Layout.bottomMargin: 1
                                Rectangle {
                                    implicitWidth: win.width<1000 ? 69 : 91; implicitHeight: win.width<1000 ? 36 : 43
                                    radius: 6; color: win.side; clip: true
                                    Image {
                                        id: gameArt; anchors.fill: parent; fillMode: Image.PreserveAspectFit
                                        sourceSize: Qt.size(192,91); asynchronous: true; source: gameRow.modelData.icon || ""
                                    }
                                    Image {
                                        visible: gameArt.status!==Image.Ready; anchors.centerIn: parent
                                        sourceSize: Qt.size(24,24); source: win.svg(symbols[1],win.sub)
                                    }
                                }
                                ColumnLayout {
                                    Layout.fillWidth: true; Layout.preferredWidth: 1; spacing: 4
                                    Txt {
                                        Layout.fillWidth: true; font.weight: Font.DemiBold; font.pixelSize: 15
                                        text: gameRow.modelData.title
                                        ToolTip.visible: gameHover.hovered; ToolTip.text: text+" · "+gameRow.modelData.key
                                        HoverHandler { id: gameHover }
                                    }
                                    Txt {
                                        objectName: "joyRule-"+gameRow.modelData.key; Layout.fillWidth: true; font.pixelSize: 13
                                        color: gameRow.decision==="unconfirmed" || gameRow.pinned==="error" || gameRow.route?.mode==="error" ? win.warning :
                                               gameRow.pinned ? win.mint : gameRow.wanted ? win.blue : win.sub
                                        text: joyRule(gameRow.route,gameRow.pinned,gameRow.decision)
                                        ToolTip.visible: truncated && hintHover.hovered; ToolTip.text: text
                                        HoverHandler { id: hintHover }
                                    }
                                }
                                Choice {
                                    objectName: "joyMode-"+gameRow.modelData.key; Layout.preferredWidth: 177
                                    enabled: joyEditable && joyEnabled && !inSession && !!gameRow.route && !gameRow.route.locked
                                    model: joyMenu
                                    currentIndex: gameRow.route?.locked && gameRow.route?.mode==="vpn" ? 3 :
                                                  Math.max(0,joyModes.indexOf(gameRow.wanted))
                                    changed: !!gameRow.wanted
                                    onActivated: function(i) { joyChange(gameRow.modelData.key,i) }
                                    Accessible.name: win.caption("Маршрут · ")+gameRow.modelData.title
                                }
                            }
                        }
                    }
                    Body {
                        visible: !joyGames.length; objectName: "joyEmpty"
                        text: joySearch.text ? win.caption("Ничего не найдено. Проверьте название или AppID.") :
                              win.caption("Нет установленных игр Steam. После установки игры нажмите «Обновить».")
                    }
                    Btn {
                        visible: joyLimit<joyGames.length; text: win.caption("Показать ещё · ")+Math.max(0,joyGames.length-joyLimit)
                        onClicked: joyLimit+=12; Layout.alignment: Qt.AlignHCenter
                    }
                }
                Body {
                    visible: joyEnabled || inSession
                    text: win.caption("«Авто» выбирает маршрут перед стартом игры. Для обычных игр внешний UDP на высоких портах идёт напрямую, для распознанных лаунчеров — также TCP. Если прямой путь недоступен, возможен переход на проверенный VPN до запуска. Запущенную игру между сетями не переключаем.")
                }
            }

            PageScroll {
                id: servicePage; visible: page===8
                Alert {
                    visible: pending || dirty || !!tasks.connection
                    caution: true; message: tasks.connection ? win.caption("Дождитесь окончания проверки соединения.") : win.caption("Сохраните или отмените изменения перед обслуживанием.")
                }
                Box {
                    RowLayout {
                        Layout.fillWidth: true; spacing: 15
                        ColumnLayout {
                            Layout.fillWidth: true; spacing: 5
                            Heading { text: win.caption("Файлы программы") }
                            Body { text: win.caption("Установленная версия   ·   ")+(audit.tag || core || (installed ? win.caption("Не определена") : win.caption("Не обнаружена"))) }
                        }
                        Btn {
                            objectName: "checkIntegrity"; text: tasks.integrity ? win.caption("Проверяю…") : win.caption("Проверить целостность")
                            primary: !audit.repairable; enabled: serviceReady
                            onClicked: { audit=({}); serviceError=""; send("integrity") }
                        }
                    }
                    Body {
                        visible: !audit.tag
                        text: win.caption("Сверим файлы приложения и служб с контрольными суммами. Настройки сети проверим отдельно. Для этой проверки не нужен интернет.")
                    }
                    Divider { visible: !!audit.tag }
                    RowLayout {
                        visible: !!audit.tag; Layout.fillWidth: true
                        ColumnLayout {
                            Layout.fillWidth: true; spacing: 5
                            Txt {
                                objectName: "integrityResult"; Layout.fillWidth: true; font.weight: Font.DemiBold
                                color: audit.rows?.length || !audit.signed ? win.warning : win.mint
                                text: audit.tag ? win.caption("Проверено файлов — ")+audit.count+win.caption("    ·    Замечаний — ")+(audit.rows?.length || 0) : ""
                            }
                            Body { text: audit.signed ? win.caption("Подпись издателя подтверждена") : win.caption("Локальный список файлов") }
                        }
                        Btn {
                            objectName: "repairFiles"; text: win.caption("Восстановить"); primary: true
                            visible: !!audit.changed; enabled: serviceReady && !!audit.repairable
                            onClicked: repairPrompt.open()
                        }
                    }
                    Alert { visible: !!audit.warning; caution: true; message: win.caption(audit.warning) || "" }
                    Alert { visible: !!audit.message; message: win.caption(audit.message) || "" }
                    Body { visible: !!audit.settings; color: win.warning; text: win.caption("Сначала проверьте настройки сети. Восстановление файлов их не изменяет.") }
                    Repeater {
                        model: audit.rows || []
                        RowLayout {
                            required property var modelData
                            Layout.fillWidth: true; spacing: 10
                            Body { text: modelData.title; color: win.ink }
                            Txt { text: win.caption(modelData.value); color: win.warning; font.pixelSize: 13 }
                        }
                    }
                }
                Alert { visible: serviceError!==""; message: win.caption(serviceError); caution: true }
                Box {
                    Heading { text: win.caption("Удаление NoVPN") }
                    Body { text: win.caption("Вернём исходные ярлыки и автозапуск текущего пользователя. Службы и сетевые правила NoVPN будут удалены для всех пользователей компьютера.") }
                    ColumnLayout {
                        Layout.fillWidth: true; spacing: 2
                        RadioButton {
                            id: keepData; objectName: "keepData"; checked: true
                            text: win.caption("Сохранить настройки и резервные копии")
                            font.pixelSize: 14; palette.windowText: win.ink; palette.buttonText: win.ink
                        }
                        Body { Layout.leftMargin: 33; text: win.caption("Создадим копию активных правил для повторной установки.") }
                        RadioButton {
                            id: eraseData; objectName: "eraseData"
                            text: win.caption("Удалить все данные NoVPN")
                            font.pixelSize: 14; palette.windowText: win.ink; palette.buttonText: win.ink
                        }
                        Body { Layout.leftMargin: 33; text: win.caption("Включая системные настройки, ваши профили, правила и резервные копии.") }
                    }
                    Divider {}
                    RowLayout {
                        Layout.fillWidth: true
                        Body { text: win.caption("Сначала покажем, что изменится, и запросим подтверждение.") }
                        Btn {
                            objectName: "removeSystem"; text: tasks.removalPlan ? win.caption("Проверяю…") : win.caption("Удалить NoVPN")
                            fg: win.danger; enabled: serviceReady
                            onClicked: { serviceError=""; send("removalPlan",{purge:eraseData.checked}) }
                        }
                    }
                }
            }
            PageScroll {
                visible: page===7
                Box {
                    visible: localInstaller
                    Heading { text: win.caption("Локальная сборка   ")+version }
                    Body { text: win.caption("Контрольная сумма локального установщика совпадает. Перед запуском NoVPN проверит подпись из архива. Вход в GitHub не требуется.") }
                    Btn { objectName: "localInstall"; text: installed ? win.caption("Обновить службы") : win.caption("Установить службы"); primary: true
                        enabled: serviceReady; onClicked: requestInstall({local:true}) }
                }
                Box {
                    RowLayout {
                        Layout.fillWidth: true
                        Image { source: "image://apps/logo"; sourceSize: Qt.size(48,48); Layout.rightMargin: 9 }
                        ColumnLayout {
                            Layout.fillWidth: true; spacing: 3
                            Heading { text: "NoVPN Desktop   "+version }
                            Body { text: win.caption("Системные компоненты   ·   ")+(core || (installed ? win.caption("Установлены без номера версии") : win.caption("Не установлены"))) }
                        }
                        Btn {
                            objectName: "checkRelease"; text: checking ? win.caption("Проверка…") : win.caption("Проверить")
                            primary: !release.newer || !release.archive; enabled: !updateBusy
                            onClicked: send("release")
                        }
                    }
                    Divider {}
                    RowLayout {
                        Layout.fillWidth: true
                        Body {
                            objectName: "updateSource"
                            text: checking ? win.caption("Проверяю последний стабильный выпуск…") :
                                  win.caption("Публичные выпуски 240n/NoVPN на GitHub. Вход не требуется.")
                        }
                        Btn {
                            objectName: "openReleases"
                            text: win.caption("Открыть релизы"); flatStyle: true; fg: win.blue
                            onClicked: Qt.openUrlExternally("https://github.com/240n/NoVPN/releases/latest")
                        }
                    }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 8
                        Btn {
                            objectName: "telegramChannel"; text: win.caption("Новости в Telegram"); flatStyle: true; fg: win.blue
                            onClicked: Qt.openUrlExternally("https://t.me/novpnappli")
                        }
                        Btn {
                            objectName: "aurSearch"; text: win.caption("Найти в AUR"); flatStyle: true; fg: win.blue
                            onClicked: Qt.openUrlExternally("https://aur.archlinux.org/packages?K=novpn-desktop")
                        }
                        Body { text: win.caption("Пакет novpn-desktop пока не опубликован.") }
                    }
                    Alert {
                        objectName: "releaseError"; visible: !!release.error && !checking
                        caution: true; message: win.caption(release.error) || ""
                    }
                }
                Alert {
                    objectName: "signatureError"; visible: !!release.proofError && !checking
                    caution: true
                    message: (win.caption(release.proofError) || "")+win.caption(" Повторите проверку релиза кнопкой «Проверить».")
                }
                Box {
                    visible: !!release.tag
                    Heading {
                        objectName: "releaseStatus"
                        text: release.newer ? win.caption("Доступна версия ")+release.tag :
                              release.tag && core===release.tag ? win.caption("Установлена последняя версия ")+release.tag :
                              win.caption("Обновлений нет")
                    }
                    Body {
                        visible: !!release.newer
                        color: savedZip.path ? win.mint : !release.archive ? win.warning : win.sub
                        text: tasks.download ? win.caption("Загружаю ZIP и проверяю подпись…") :
                              waitingForApps ? win.caption("Ожидаю выхода приложений. До 30 секунд.") :
                              tasks.updatePlan ? win.caption("Проверяю активные приложения…") :
                              tasks.install ? win.caption("Проверяю установщик. Дождитесь системного окна.") :
                              savedZip.path ? win.caption("Подпись ZIP и SHA-256 проверены. Архив сохранён без установки.") :
                              !release.zipSigned ? win.caption("Нет подписи ZIP. Сохранение архива недоступно.") :
                              !release.archive ? win.caption("Нет подходящего ZIP с контрольной суммой.") :
                              win.caption("Перед сохранением ZIP в загрузках NoVPN проверит подпись архива и SHA-256.")
                    }
                    RowLayout {
                        visible: !!release.newer
                        Btn {
                            objectName: "downloadZip"; visible: !!release.newer && !!release.archive
                            text: tasks.download ? win.caption("Загрузка…") : savedZip.path ? win.caption("Скачать ещё раз") : win.caption("Скачать ZIP")
                            primary: !savedZip.path
                            enabled: !updateBusy
                            onClicked: send("download",{tag:release.tag,revision:release.revision})
                        }
                        Btn {
                            visible: !!savedZip.folder && !tasks.download; text: win.caption("Открыть папку"); primary: true
                            onClicked: Qt.openUrlExternally(savedZip.folder)
                        }
                        Btn {
                            objectName: "installRelease"
                            visible: !!release.newer && !!release.available
                            text: win.caption("Проверить и установить"); enabled: serviceReady
                            onClicked: {
                                requestInstall({tag:release.tag,revision:release.revision})
                            }
                        }
                    }
                    Body {
                        objectName: "savedArchive"; visible: !!release.newer && !!savedZip.path && !tasks.download; color: win.mint
                        text: savedZip.path || ""
                    }
                    RowLayout {
                        visible: !!release.newer || !!release.canVerify
                        spacing: 12
                        Body {
                            objectName: "signatureStatus"
                            color: !release.canVerify ? win.warning : signatureOk ? win.mint : win.sub
                            text: !release.signed ? win.caption("Установщик без подписи. Установка заблокирована.") :
                                  !release.canVerify ? win.caption("Файлы для установки неполные.") :
                                  tasks.signature ? win.caption("Загружаю установщик для проверки без запуска…") :
                                  signatureOk ? win.caption("Подпись установщика ")+release.tag+win.caption(" подтверждена. Установка не запускалась.") :
                                  !release.newer ? win.caption("Можно проверить подпись установщика этой версии на GitHub без переустановки.") :
                                  win.caption("Подпись установщика можно проверить отдельно. При установке NoVPN проверит её снова.")
                        }
                        Btn {
                            objectName: "verifyInstaller"; visible: !!release.canVerify
                            text: tasks.signature ? win.caption("Проверка…") : win.caption("Проверить подпись")
                            enabled: !updateBusy
                            onClicked: send("signature",{tag:release.tag,revision:release.revision})
                        }
                    }
                    Btn {
                        id: showNotes; visible: !!release.notes; checkable: true; flatStyle: true
                        text: checked ? win.caption("Скрыть описание") : win.caption("Что изменилось в ")+(release.tag || "")
                    }
                    Body { visible: showNotes.checked && !!release.notes; text: release.notes || "" }
                }
                Box {
                    Heading { text: win.caption("Уведомления") }
                    RowLayout {
                        Layout.fillWidth: true
                        Body { text: integratedBuild ? win.caption("Проверять обновления при запуске и раз в шесть часов. Установка только с подтверждением.") :
                            win.caption("В переносном окне проверка доступна вручную.") }
                        Switch { objectName: "periodicUpdates"; checked: integratedBuild && !!prefs.updates; enabled: integratedBuild; Accessible.name: win.caption("Проверять обновления")
                            onClicked: send("preference",{key:"updates",value:checked}) }
                    }
                    Divider {}
                    RowLayout {
                        Layout.fillWidth: true
                        Body { text: win.caption("Сообщать, если режим отдельной группы игры Steam отличается от правила") }
                        Switch { checked: prefs.notifications!==false; Accessible.name: win.caption("Уведомлять о режиме игры")
                            onClicked: send("preference",{key:"notifications",value:checked}) }
                    }
                    Divider {}
                    RowLayout {
                        Layout.fillWidth: true
                        Body { text: win.caption("Предупреждать, если Electron или Chromium вышел из группы NoVPN или трафик замечен в туннеле") }
                        Switch { objectName: "browserAlerts"; checked: prefs.browserAlerts!==false
                            Accessible.name: win.caption("Уведомлять об отклонениях от прямого маршрута")
                            onClicked: send("preference",{key:"browserAlerts",value:checked}) }
                    }
                }
            }

            Divider {}
            RowLayout {
                Layout.fillWidth: true; Layout.margins: 15; Layout.leftMargin: 26; Layout.rightMargin: 26; spacing: 10
                Body {
                    text: waitingForApps ? win.caption("Ожидаю выхода приложений. До 30 секунд.") :
                          tasks.updatePlan ? win.caption("Проверяю активные приложения…") :
                          busy ? (tasks.install ? win.caption("Дождитесь завершения обновления…") : win.caption("Сохраняю изменения…")) : win.caption(note) ||
                          (pending ? win.caption("Несохранённых изменений: ")+count+(restoring ? win.caption("   ·   Копия") : "") :
                          showProblem ? browserProblem.name+" · "+win.caption(browserProblem.warning || browserProblem.tunnel) :
                          page===0 ? win.caption("Показано ")+rows.length+win.caption(" из ")+(category ? members.length : apps.length)+win.caption("   ·   Напрямую ")+(category ? members : apps).filter(a=>a.mode>0).length :
                          page===1 ? win.caption("В библиотеке Steam: ")+games.length :
                          page===2 ? win.caption("Групп процессов: ")+meter.items.length :
                          page===4 && dirty ? win.caption("Настройки сети ещё не применены.") :
                          !advanced ? win.caption("Для всех функций обновите системные службы через NoVPN-Linux.sh.") :
                          win.caption("Закрытие окна не останавливает службы NoVPN."))
                    color: (note && error) || showProblem ? win.warning : win.sub; font.pixelSize: 13; maximumLineCount: 4
                }
                Btn { visible: showProblem; text: win.caption("Подробнее"); onClicked: { page=2; launchView=false; browserView=true; send("browsers") } }
                Btn { visible: !!note && !busy; symbol: cross; flatStyle: true; Accessible.name: win.caption("Закрыть сообщение"); onClicked: note="" }
                Btn { visible: localInstaller && page===0 && !pending && !note && !dirty; text: installed ? win.caption("Обновить службы") : win.caption("Установить службы")
                    enabled: !updateBusy; onClicked: requestInstall({local:true}) }
                Btn { objectName: "cancelButton"; visible: pending; text: win.caption("Отменить"); enabled: !busy; onClicked: clearPending() }
                Btn { objectName: "applyButton"; visible: rulePage || pending; text: win.caption("Применить"); enabled: pending && !busy; primary: true; onClicked: confirm.open() }
            }
        }
    }
}
