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
    property int page: 0
    property var apps: []
    property var games: []
    property var categories: []
    property string category: ""
    property string strictProblem: ""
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
    property var net: ({rows:[], state:"Проверка…", iface:"…", good:false})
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
    property var login: ({active:false,code:""})
    readonly property bool checking: !!(tasks.release || tasks.periodic)
    readonly property bool githubBusy: checking || login.active || !!tasks.download || !!tasks.signature || busy
    property bool gh: false
    property bool localInstaller: false
    property var meter: ({items:[],history:[],source:"",rx:"—",tx:"—"})
    readonly property bool foreground: visible && visibility!==Window.Minimized
    readonly property bool collectTraffic: foreground && page===2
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
    readonly property bool serviceReady: !githubBusy && !pending && !dirty && !tasks.connection && !tasks.compare && !tasks.removalPlan && !tasks.integrity
    property var connection: ({})
    property string testKey: ""
    readonly property var testApps: apps.filter(a=>a.category!=="vpn")
    readonly property var testEntry: testApps.find(a=>a.key===testKey)
    readonly property var testModes: modeNames.concat(["ViaVPN · нужен туннель"])
    readonly property var testServices: ["steam","battle","rockstar","models","host"]
    readonly property var testNames: ["Steam","Battle.net","Rockstar Social Club","Hugging Face","Другой сайт"]
    readonly property var testHosts: ["store.steampowered.com, узлы steamserver.net и steamcontent.com",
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
    function ms(value) { return value===null || value===undefined ? "—" : (value<1 ? "<1" : value)+" мс" }
    function resultColor(value) {
        return value==="ok" ? mint : value==="warning" ? warning : dark ? "#ff9ea9" : "#b22e42"
    }
    property string routeLabel: ""
    property string scope: ""
    property var tasks: ({})
    readonly property bool busy: !!(tasks.apply || tasks.configure || tasks.install || tasks.maintenance)
    readonly property bool rulePage: page < 2
    property bool onlyRules: false
    property string note: ""
    property bool error: false
    property bool dirty: false
    property bool autoIface: true
    property string iface: ""
    property string domainList: ""
    property bool loadingDraft: false
    readonly property var names: ["Приложения", "Игры Steam", "Активность", "Диагностика", "Сеть", "Профили", "Журнал", "Обновления", "Обслуживание"]
    readonly property var hints: [
        "Выберите категорию или настройте приложения по отдельности. Правила действуют при следующем запуске.",
        "Индивидуальные правила игр. Параметры запуска в Steam имеют приоритет.",
        "Скорость соединений по группам процессов NoVPN и Steam.",
        "Маршруты, серверы DNS и состояние служб.",
        "Физический адаптер и исключения для всех пользователей NoVPN.",
        "Наборы правил для работы и игр, перенос и восстановление настроек.",
        "События NoVPN на этом компьютере.",
        "Стабильные версии из закрытого репозитория 240n/NoVPN.",
        "Проверка целостности, восстановление и удаление программы."
    ]
    readonly property var symbols: ["M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
        "M7 6h10q3 0 4 6l1 5q0 5-5 0l-2-2H9l-2 2q-5 5-5 0l1-5q1-6 4-6z M6 10v4m-2-2h4m7-1h.1m3 2h.1",
        "M2 12h5l3-9 4 18 3-9h5",
        "M12 3a9 9 0 1 1-9 9 9 9 0 0 1 9-9 M12 12l5-4 M5 12h1m12 0h1M12 5v1",
        "M9 2h6v6H9z M3 16h6v6H3z M15 16h6v6h-6z M12 8v4M6 16v-4h12v4",
        "M3 6h4m4 0h10M3 12h10m4 0h4M3 18h6m4 0h8M7 4h4v4H7zM13 10h4v4h-4zM9 16h4v4H9z",
        "M5 3h14v18H5z M9 8h6m-6 4h6m-6 4h4",
        "M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5",
        "M14 4a6 6 0 0 0-5 8L3 18l3 3 6-6a6 6 0 0 0 8-7l-4 4-4-4 4-4z"]
    readonly property string reloadIcon: "M20 11a8 8 0 1 0-2 7M20 4v7h-7"
    readonly property string plus: "M12 4v16 M4 12h16"
    readonly property string cross: "M6 6l12 12 M6 18 18 6"
    readonly property var modeNames: ["Как в системе","Напрямую","Прямой · DNS системы","Только напрямую"]
    readonly property var gameModes: ["По умолчанию","Напрямую","Как в системе"]
    function svg(path, stroke) {
        return "data:image/svg+xml,"+encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path d="'+path+'" stroke="'+stroke+'" fill="none" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"/></svg>')
    }
    function send(kind,args) { backend.request(kind, args || {}) }
    function mode(item) { return changes[item.key] ?? item.mode }
    function label(key, value) { return (key.endsWith(".desktop") ? modeNames : gameModes)[value] }
    function change(item, value) {
        if (value === 2 && item.key.endsWith(".desktop") && !advanced) {
            announce("Для системного DNS при прямом запуске обновите службы через NoVPN-Linux.sh.",true)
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
        if (collectTraffic) send("meter",{active:true})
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
        iface = data.iface
        domainList = data.domains
        domainInput.text = domainList
        loadingDraft = false
        dirty = changed
    }
    property bool steamDirect: apps.some(a => a.key === "steam.desktop" && mode(a) > 0)
    property var rows: {
        let q = search.text.trim().toLowerCase()
        let all = page === 0 ? apps : games
        return all.filter(a => (page!==0 || !category || a.category===category) && (!onlyRules || (page===0 ? mode(a)>0 : mode(a)!==0))
                          && (a.title+" "+a.detail+" "+(a.categoryTitle || "")).toLowerCase().includes(q))
    }
    property var modified: apps.concat(games).filter(a => changes[a.key] !== undefined)
    property var graph: meter.items.find(item => item.scope === scope) || meter
    onPageChanged: {
        if (page!==2) { launchView=false; browserView=false }
        search.text = ""; onlyRules = false
        if (page===8) { keepData.checked=true; servicePage.contentItem.contentY=0 }
        if (page === 3) { send("refresh"); send("advanced") }
        if (page === 4 && !dirty) send("refresh")
        if (page === 6) send("journal")
        list.positionViewAtBeginning()
    }
    onCollectTrafficChanged: send("meter",{active:collectTraffic})
    function requestExit(discardChanges) {
        if (tasks.download) {
            win.showNormal()
            win.raise()
            win.requestActivate()
            announce("Дождитесь завершения загрузки ZIP.",true)
            return false
        }
        if (busy || (!discardChanges && (pending || dirty))) {
            win.showNormal()
            win.raise()
            win.requestActivate()
            if (busy) announce("Дождитесь сохранения изменений.",true)
            else if (!discard.visible) discard.open()
            return false
        }
        send("exit")
        return true
    }
    onClosing: function(event) { event.accepted = requestExit(false) }
    Component.onCompleted: refresh()
    Timer { id: dismiss; interval: 8000; onTriggered: note = "" }
    Timer { interval: 1000; repeat: true; running: win.collectTraffic; onTriggered: send("meter",{active:true}) }
    Timer { interval: 45000; repeat: true; running: win.foreground; onTriggered: send("refresh") }
    Shortcut { sequence: "Ctrl+F"; enabled: rulePage; onActivated: search.forceActiveFocus() }
    Shortcut { sequence: "F5"; onActivated: refresh() }
    Shortcut { sequence: "Ctrl+S"; enabled: pending && !busy; onActivated: confirm.open() }
    Connections {
        target: backend
        function onCloseRequested() { win.requestExit(false) }
        function onJob(kind,started) {
            if (started && (kind==="signature" || kind==="install" || kind==="release")) signatureOk=false
            let jobs=Object.assign({},tasks); jobs[kind]=started; tasks=jobs
        }
        function onDelivered(kind,data) {
            switch(kind) {
                case "removalPlan":
                    if (data.error) { serviceError=data.error; servicePage.contentItem.contentY=0 }
                    else if (page===8) { review=data; removalPrompt.open() }
                    break
                case "integrity":
                case "maintenance":
                    if (data.removed) { removedResult=data; break }
                    audit=data; serviceError=data.error || ""
                    servicePage.contentItem.contentY=0
                    if (page!==8) announce(serviceError || "Проверка файлов завершена.",!!serviceError)
                    break
                case "installation":
                    if (core!==data.core) audit=({})
                    core = data.core; installed = data.installed; localInstaller = data.localInstaller
                    if (!localInstaller && localSetup.visible) localSetup.close()
                    break
                case "list":
                    apps = data.apps; games = data.games
                    categories = data.categories || []
                    strictProblem = data.strictProblem || ""
                    if (!categories.some(group=>group.key===category)) category=""
                    support = data.steam; advanced = data.advanced; prefs = data.prefs
                    version = data.version; gh = data.gh
                    break
                case "network": net = data; break
                case "connection": connection=data; expandedTests.checked=false; break
                case "settings": config = data; if (!dirty) setDraft(data,false); break
                case "draft": setDraft(data,data.auto!==config.auto || (!data.auto && data.iface!==config.iface) || data.domains!==config.domains); break
                case "configure": dirty=false; break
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
                    if (release.accountId!==data.accountId || release.releaseId!==data.releaseId ||
                        release.tag!==data.tag || !data.newer || !data.archive ||
                        !release.archive || release.archive.digest!==data.archive.digest) savedZip=({})
                    if (!data.newer && install.visible) install.close()
                    release=data
                    break
                case "download":
                    savedZip=data
                    if (page!==7) announce("ZIP проверен и сохранён в папке загрузок.",false)
                    break
                case "signature":
                    signatureOk=!!release.canVerify && release.tag===data.tag && release.accountId===data.accountId
                    break
                case "install": release=({}); savedZip=({}); signatureOk=false; break
                case "login":
                    login=data
                    if (login.active && page===7) note=""
                    break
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
                    if (data.skipped.length) announce("Клиентов без поддержки отдельного режима — "+data.skipped.length+". Они останутся как есть.",true)
                    else note=""
                    break
                }
                case "stage":
                    changes = data.changes; skipped=data.skipped; restoring=data.restore; stageName=data.name
                    if (pending) confirm.open()
                    else announce(skipped.length ? "Нет совпадений. Не найдено записей: "+skipped.length : "Этот набор правил уже действует.",false)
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
            Txt { text: dlg.description; Layout.fillWidth: true; wrapMode: Text.Wrap; elide: Text.ElideNone; lineHeight: 1.25 }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                Btn { objectName: "dialogCancel"; text: "Отмена"; onClicked: dlg.reject() }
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
            Txt { text: result.item.title; font.weight: Font.Medium; Layout.fillWidth: true }
            Body { text: result.item.detail; font.pixelSize: 12 }
        }
        Body {
            text: result.item.value; color: result.item.ok ? win.mint : win.sub; font.weight: Font.Medium
            horizontalAlignment: Text.AlignRight; Layout.preferredWidth: 1; Layout.maximumWidth: result.width*.48
        }
    }
    Confirm {
        id: repairPrompt; objectName: "repairPrompt"; title: "Восстановить файлы NoVPN?"
        action: "Восстановить"
        description: "Будет переустановлена "+(audit.tag || "")+" из подписанного комплекта. Настройки, правила, профили и копии сохранятся. После установки файлы будут проверены снова.\n\nСлужбы маршрутизации и DNS перезапустятся для всех пользователей. Закройте Steam и приложения с активными загрузками."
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
            text: review.purge ? "Удалить NoVPN и все его данные?" : "Удалить NoVPN "+(review.tag || "")+"?"
            font.pixelSize: 19; font.bold: true; leftPadding: 22; topPadding: 20
        }
        contentItem: ColumnLayout {
            spacing: 13
            Body {
                color: win.ink
                text: "Службы, маршруты и DNS NoVPN будут отключены для всех пользователей компьютера. Сетевые соединения могут прерваться. Закройте Steam, торрент-клиенты и другие приложения с правилами."
            }
            Body { text: "Будут возвращены исходные ярлыки ("+(review.shortcuts || 0)+") и записи автозапуска ("+(review.startup || 0)+") текущего пользователя." }
            Divider {}
            Body {
                visible: !review.purge; color: win.mint
                text: "Сохраним настройки сети, профили и резервные копии. Активные правила можно будет вернуть из копии в разделе «Профили»."
            }
            Body {
                visible: !!review.purge; color: win.warning
                text: "Безвозвратно удалятся системные настройки и копии, ваши правила, профили, журнал менеджера и его резервные копии. Пользовательских файлов в списке — "+(review.count || 0)+"."
            }
            Body {
                visible: !!review.purge; font.pixelSize: 12; maximumLineCount: 6
                text: "/etc/novpn.conf   ·   /etc/novpn-dns.conf   ·   /var/backups/novpn\n"+(review.state || "")+"\n"+(review.games || "")+"\n/run/novpn   ·   Временные файлы NoVPN"
            }
            Body { text: "Личные файлы других пользователей, экспортированные копии и аккаунт GitHub сохранятся." }
            Field {
                id: eraseWord; objectName: "eraseWord"; visible: !!review.purge
                placeholderText: "Для подтверждения введите УДАЛИТЬ"; maximumLength: 7
                Accessible.name: placeholderText
            }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                Btn { objectName: "cancelRemoval"; text: "Отмена"; onClicked: removalPrompt.reject() }
                Btn {
                    objectName: "confirmRemoval"; text: review.purge ? "Удалить всё" : "Удалить NoVPN"; fg: win.danger
                    enabled: !!review.token && (!review.purge || eraseWord.text==="УДАЛИТЬ") && win.serviceReady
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
                Heading { text: removedResult.message || "Обслуживание NoVPN" }
            }
            Body {
                text: !removedResult.removed ? "Подтвердите действие в системном окне. Дождитесь окончания операции." :
                    removedResult.purge ? "Проверка оставшихся файлов завершена." : "Настройки и резервные копии сохранены."
            }
            Body { visible: !!removedResult.backup; text: "Копия правил\n"+(removedResult.backup || "") }
            Body {
                visible: !!removedResult.remaining?.length; color: win.warning
                text: "Остались файлы или компоненты ("+(removedResult.remaining?.length || 0)+")"
            }
            ScrollView {
                visible: !!removedResult.remaining?.length; Layout.fillWidth: true
                Layout.preferredHeight: Math.min(145,remainingList.implicitHeight)
                contentWidth: availableWidth
                Body { id: remainingList; text: (removedResult.remaining || []).join("\n"); width: parent.width; color: win.ink }
            }
            Btn { objectName: "finishRemoval"; visible: !!removedResult.removed; text: "Закрыть NoVPN"; Layout.alignment: Qt.AlignRight; primary: true; onClicked: send("exit") }
        }
    }
    Confirm {
        id: discard; objectName: "discardChanges"; title: "Выйти из NoVPN?"; description: "Несохранённые изменения будут потеряны."
        action: "Выйти"; onAccepted: win.requestExit(true)
    }
    Confirm {
        id: confirmTest; objectName: "confirmConnection"
        property var request: ({})
        title: "Проверить соединение?"
        action: "Проверить"
        description: "Правило «"+(testModes[request.mode] || "")+"». Проверяемые адреса — "+
            (request.host && request.profile==="host" ? request.host : testHosts[testServices.indexOf(request.profile)] || "")+
            ". Серверы увидят адрес выбранного выхода. "+
            ([1,3].includes(request.mode) ? "Будут отдельно проверены настроенные прямые DNS. " : "")+
            "В системном режиме выход зависит от состояния VPN. Данные аккаунта не отправляются."
        onAccepted: { connection=({}); send("connection",request) }
    }
    Confirm {
        id: external
        property string kind
        title: kind==="ip" ? "Сравнить внешние IP?" : "Измерить задержку?"
        action: "Продолжить"
        description: kind==="ip" ?
            "NoVPN сделает два HTTPS-запроса к ifconfig.me. Сервис увидит оба адреса, в том числе IP провайдера. Результат появится только в этом окне." :
            "На "+targetBox.currentText+" будут отправлены по шесть ICMP-запросов напрямую и по системному маршруту. Контрольный сервер увидит оба адреса."
        onAccepted: send("compare",{action:kind,target:targetBox.currentText})
    }
    Confirm {
        id: confirmNetwork; title: "Обновить маршруты NoVPN?"; action: "Подтвердить"
        description: "Изменения затронут всех пользователей компьютера. Интерфейс и настройки DNS обновятся сразу. Активные соединения могут прерваться. Требуется подтверждение администратора."
        onAccepted: send("configure",{auto:autoIface,iface:iface,domains:domainList})
    }
    Confirm {
        id: deleteProfile; property string profile
        title: "Удалить профиль?"; action: "Удалить"
        description: "Профиль «"+profile+"» будет удалён. Текущие ярлыки останутся без изменений."
        onAccepted: send("remove",{name:profile})
    }
    Confirm {
        id: localSetup
        title: installed ? "Обновить службы NoVPN?" : "Установить NoVPN?"
        action: installed ? "Обновить" : "Установить"
        description: "Закройте Steam и игры. NoVPN проверит подпись комплекта "+version+" и сохранит настройки. Установщик запросит права администратора. Подключение может прерваться. После установки менеджер перезапустится на этой вкладке."
        onAccepted: send("install",{local:true})
    }
    Confirm {
        id: install; title: "Обновить NoVPN?"; action: "Проверить и установить"
        property var requested: ({})
        description: "Закройте игры, Steam и торрент-клиенты. NoVPN проверит подпись версии "+(requested.tag || "")+" и сохранит настройки. Установщик запросит права администратора. Подключение может прерваться. После обновления менеджер перезапустится на этой вкладке."
        onAccepted: send("install",requested)
    }
    Confirm {
        id: auth; title: "Войти через GitHub?"; action: "Открыть вход"
        description: "В браузере выберите аккаунт с доступом к 240n/NoVPN и проверьте разрешения. GitHub CLI запомнит активный аккаунт. Если системное хранилище недоступно, gh может сохранить токен в открытом виде в своём файле настроек."
        onAccepted: send("login")
    }
    Dialog {
        id: confirm; objectName: "reviewDialog"
        width: Math.min(win.width-60,620); anchors.centerIn: Overlay.overlay
        modal: true; padding: 23
        background: Rectangle { color: win.paper; radius: 14; border.color: win.line }
        contentItem: ColumnLayout {
            spacing: 15
            Heading { text: stageName || "Применить правила?"; font.pixelSize: 20 }
            Body { text: "Изменений: "+count+". Перед сохранением NoVPN создаст резервную копию." }
            ListView {
                visible: count>0; model: modified; clip: true
                Layout.fillWidth: true; Layout.preferredHeight: Math.min(count*40,Math.max(80,win.height-535),240)
                ScrollBar.vertical: ScrollBar {}
                delegate: RowLayout {
                    required property var modelData
                    height: 40; width: ListView.view.width-14
                    Txt { text: modelData.title; Layout.fillWidth: true; font.weight: Font.DemiBold }
                    Txt { text: label(modelData.key,mode(modelData)); color: win.blue }
                }
            }
            Body { visible: skipped.length>0; text: "Пропущено недоступных программ и игр: "+skipped.length; color: win.warning }
            Body { visible: restoring; text: "Копия заменит пользовательские профили. Параметры сети откроются как черновик." }
            Body { visible: modified.some(a=>a.key.endsWith(".desktop")); text: "Изменятся ярлыки меню и одноимённые записи автозапуска." }
            Body { visible: modified.some(a=>!a.key.endsWith(".desktop") && mode(a)>0)
                text: "Для игр будет установлен обработчик NoVPN в ~/.local/bin. Неизвестный обработчик останется без изменений." }
            Alert { caution: true
                message: disablingStrict && enablingStrict ? "У части клиентов снимается привязка, их трафик может попасть в VPN. Для остальных выбран прямой DNS 1.1.1.1 и 1.0.0.1. Участники раздачи увидят IP провайдера." :
                    disablingStrict ? "У выбранных торрент-клиентов снимается привязка. Их соединения и DNS снова могут попасть в VPN." :
                    enablingStrict ? "Участники раздачи увидят IP провайдера. Запросы DNS пойдут напрямую к 1.1.1.1 и 1.0.0.1. Закройте уже запущенные клиенты и откройте их из меню." :
                    "При прямом подключении сайты видят IP провайдера. Kill Switch может заблокировать соединение. Без этой защиты при обрыве VPN другой трафик тоже может пойти напрямую."
            }
            RowLayout {
                Layout.alignment: Qt.AlignRight
                Btn { objectName: "reviewBack"; text: "Назад"; onClicked: confirm.reject() }
                Btn { objectName: "reviewSave"; text: "Сохранить"; primary: true; enabled: !busy; onClicked: confirm.accept() }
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
                    model: names
                    ColumnLayout {
                        id: nav
                        required property int index
                        required property string modelData
                        Layout.fillWidth: true; spacing: 0
                        Divider { visible: nav.index===4; Layout.topMargin: 9; Layout.bottomMargin: 13 }
                        Btn {
                            Layout.fillWidth: true; implicitHeight: 42
                            objectName: "nav-"+nav.index; symbol: symbols[nav.index]; text: nav.modelData; selected: page===nav.index
                            flatStyle: true; onClicked: page = nav.index
                            Rectangle {
                                visible: (nav.index===4 && dirty) || (nav.index===7 && (!!release.newer || localInstaller)) || (nav.index===2 && browserIssues>0)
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
                    objectName: "hideToTray"; text: "Свернуть в трей"; onClicked: send("hide")
                }
                Divider { Layout.bottomMargin: 10 }
                RowLayout {
                    Layout.leftMargin: 9; spacing: 8
                    Rectangle { width: 8; height: 8; radius: 4; color: net.good ? win.mint : win.warning }
                    Txt { text: net.iface; font.weight: Font.DemiBold; Layout.fillWidth: true }
                }
                Txt { text: net.state; color: win.sub; font.pixelSize: 12; Layout.leftMargin: 25; Layout.bottomMargin: 9 }
            }
        }
        ColumnLayout {
            Layout.fillWidth: true; Layout.fillHeight: true; spacing: 0
            RowLayout {
                Layout.fillWidth: true; Layout.margins: 26; Layout.bottomMargin: 7
                Txt { text: browserView ? "Electron и Chromium" : page===2 && launchView ? "Запуски Steam" : names[page]; font.pixelSize: 26; font.weight: Font.Bold; Layout.fillWidth: true }
                Btn {
                    objectName: "torrentCheck"
                    visible: page===0 && torrents && strictReady
                    text: tasks.torrentCheck ? "Проверка…" : "Проверить привязку"
                    symbol: symbols[3]; enabled: !busy && !tasks.torrentCheck
                    onClicked: send("torrentCheck")
                }
                Btn {
                    visible: page===1; text: "Тест связи"; symbol: symbols[3]
                    onClicked: { page=3; checksPage.currentIndex=0 }
                }
                Btn {
                    visible: [0,1,3,4,6].includes(page); symbol: reloadIcon
                    text: page===3 && tasks.advanced ? "Проверка…" : "Обновить"
                    enabled: !busy && !pending && !tasks.advanced; onClicked: refresh()
                }
                Btn {
                    objectName: "browserReport"
                    visible: page===2 && !launchView
                    text: browserView ? "Графики трафика" : "Electron и Chromium"+(browserIssues ? " · "+browserIssues : "")
                    fg: browserIssues && !browserView ? win.warning : win.ink
                    onClicked: { browserView=!browserView; if (browserView) send("browsers") }
                }
                Btn {
                    objectName: "steamLaunches"
                    visible: page===1 || (page===2 && !browserView)
                    text: page===2 && launchView ? "Графики трафика" : "Запуски Steam"
                    symbol: page===2 && launchView ? symbols[2] : symbols[1]
                    onClicked: { page=2; launchView=!launchView }
                }
                Btn { visible: page===2 && scope!=="" && !launchView && !browserView; text: "Все процессы"; onClicked: scope="" }
            }
            Body {
                Layout.leftMargin: 27; Layout.rightMargin: 26; Layout.bottomMargin: 18
                color: (!installed && page!==8) || (page===1 && (!steamDirect || !support)) ? win.warning : win.sub
                font.pixelSize: 14
                text: !installed && page!==8 ? "Установите NoVPN для управления правилами. Доступен только просмотр." :
                      page===1 && !support ? "Для игр нужен обработчик Steam из комплекта NoVPN." :
                      page===1 && !steamDirect ? "Для индивидуальных правил запустите клиент Steam через NoVPN." :
                      browserView ? "Группа задаёт правило для новых соединений. Выходной интерфейс виден только при передаче данных." :
                      page===2 && launchView ? "Как NoVPN распознал игру, выбрал правило и проверил исходящий трафик." : hints[page]
            }

            ColumnLayout {
                visible: rulePage; Layout.fillWidth: true; Layout.fillHeight: true; spacing: 0
                RowLayout {
                    Layout.fillWidth: true; Layout.leftMargin: 26; Layout.rightMargin: 26; Layout.bottomMargin: 15; spacing: 10
                    Field {
                        id: search; objectName: "search"
                        placeholderText: page===0 ? "Название или файл ярлыка" : "Название или AppID"
                        leftPadding: 39; rightPadding: 34
                        Image { x: 12; y: 11; sourceSize: Qt.size(18,18); source: win.svg("M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0m-2 5 6 6",win.sub) }
                        ToolButton {
                            anchors.right: parent.right; anchors.verticalCenter: parent.verticalCenter
                            visible: !!search.text; width: 35; height: 35; onClicked: search.clear()
                            icon.source: win.svg(cross,win.sub); Accessible.name: "Очистить поиск"
                        }
                    }
                    Choice {
                        id: groupFilter; objectName: "categoryFilter"
                        visible: page===0
                        Layout.preferredWidth: win.width<1020 ? 176 : 213
                        model: categories.map(g=>g.title+"  ·  "+g.count)
                        currentIndex: Math.max(0,categories.findIndex(g=>g.key===category))
                        Accessible.name: "Категория приложений"
                        onActivated: function(index) {
                            category=categories[index].key
                            search.clear(); onlyRules=false; list.positionViewAtBeginning()
                        }
                    }
                    Btn { text: "Все"; selected: !onlyRules; onClicked: onlyRules=false }
                    Btn { text: page===0 ? "С правилом" : "Свои правила"; selected: onlyRules; onClicked: onlyRules=true }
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
                                text: torrents ? (protectedCount ? "Выбрано "+protectedCount+" из "+members.length+"  ·  только через "+net.iface :
                                                  "Привязка к "+net.iface+" и отдельный DNS") :
                                    vpnClients ? "Системный маршрут для VPN" : "Общий маршрут для категории"
                            }
                            Body {
                                color: win.ink
                                text: torrents ? (protectedCount ? "DNS 1.1.1.1 и 1.0.0.1. При потере адаптера передача блокируется." :
                                                 "В режиме «Только напрямую» и трафик, и DNS идут через этот адаптер. При его отключении передача блокируется.") :
                                    vpnClients ? "Клиенты сами управляют туннелем. Правила других категорий на них не влияют." :
                                    (rows.length<members.length ? "Действие затронет всю категорию, включая скрытые приложения. Всего — "+members.length+"." :
                                     "Приложений в категории — "+members.length+". Выберите общий маршрут, затем укажите исключения в списке.")
                            }
                            Body {
                                visible: torrents && (!!strictProblem || members.some(a=>!a.strict))
                                color: win.warning
                                text: strictProblem || "Доступно для нативных qBittorrent, Transmission, KTorrent и Hydra Launcher. Остальные ярлыки будут пропущены."
                            }
                        }
                        Btn {
                            objectName: "groupReset"
                            visible: !vpnClients && !torrents || members.some(a=>mode(a)>0)
                            enabled: !busy && installed && members.some(a=>mode(a)>0)
                            text: "Как в системе"; onClicked: selectGroup(0)
                        }
                        Btn {
                            objectName: "groupDirect"
                            visible: !vpnClients && (!torrents || strictReady)
                            primary: true
                            enabled: !busy && installed && members.some(a=>torrents ? a.strict && mode(a)!==3 : mode(a)!==1)
                            text: torrents ? (enabled ? "Только напрямую" : protectedCount ? "Выбрано" : "Недоступно") : "Напрямую"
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
                                Txt { text: cell.item.title; font.weight: Font.DemiBold; font.pixelSize: 15; Layout.fillWidth: true
                                    ToolTip.visible: truncated && titleHover.hovered; ToolTip.text: text; HoverHandler { id: titleHover } }
                                Txt { text: page===0 && !category && cell.item.categoryTitle ? cell.item.categoryTitle+"  ·  "+cell.item.detail : cell.item.detail; color: win.sub; font.pixelSize: 12; Layout.fillWidth: true }
                            }
                            Txt {
                                visible: list.width>=745
                                text: page===1 && (!steamDirect || !support) ? "Неактивно" : cell.direct ? "Через "+net.iface : "По умолчанию"
                                color: cell.direct && (page!==1 || (steamDirect && support)) ? win.mint : win.sub
                                font.pixelSize: 13; Layout.preferredWidth: 137
                            }
                            Btn {
                                visible: page===0 && cell.item.category!=="vpn"
                                objectName: "probe-"+cell.item.key
                                enabled: installed && !busy && !tasks.connection
                                flatStyle: true; symbol: symbols[3]
                                Accessible.name: "Проверить соединение · "+cell.item.title
                                ToolTip.visible: hovered; ToolTip.text: "Проверить соединение"
                                onClicked: openTest(cell.item.key)
                            }
                            Choice {
                                id: routeChoice; objectName: "mode-"+cell.item.key
                                Layout.preferredWidth: page===1 ? 180 : 218
                                property var availableModes: routeValues(cell.item)
                                enabled: !busy && installed && (page!==1 || support) && availableModes.length>1
                                model: availableModes.map(value=>page===1 ? gameModes[value] : modeNames[value])
                                currentIndex: Math.max(0,availableModes.indexOf(mode(cell.item)))
                                onActivated: function(index) { change(cell.item,availableModes[index]) }
                                changed: changes[cell.item.key]!==undefined
                                Accessible.name: cell.item.title
                            }
                        }
                    }
                    Body {
                        anchors.centerIn: parent; visible: list.count===0
                        text: search.text ? "Ничего не найдено" : page===1 && !games.length ? "Не найдены установленные игры Steam" : "Нет выбранных правил"
                    }
                }
            }

            // Traffic is collected only while the activity page is visible.
            ColumnLayout {
                visible: page===2 && !launchView && !browserView; Layout.fillWidth: true; Layout.fillHeight: true
                Layout.leftMargin: 27; Layout.rightMargin: 27; spacing: 13
                Box {
                    RowLayout {
                        Layout.fillWidth: true; spacing: 18
                        Heading { text: graph.title || "Все процессы" }
                        Btn {
                            objectName: "activityTest"; text: "Проверка соединения"; symbol: symbols[3]
                            onClicked: openTest(apps.some(a=>a.key==="steam.desktop") ? "steam.desktop" : "")
                        }
                        Txt { text: "↓  "+graph.rx; color: win.blue; font.weight: Font.DemiBold }
                        Txt { text: "↑  "+graph.tx; color: win.mint; font.weight: Font.DemiBold }
                    }
                    Canvas {
                        id: chart; objectName: "chart"
                        property color gridColor: win.line
                        onGridColorChanged: requestPaint()
                        function rate(n) {
                            const units=["Б/с","КиБ/с","МиБ/с","ГиБ/с"]
                            let i=0
                            while (n>=1024 && i<3) { n/=1024; i++ }
                            return n.toFixed(n>10 || i===0 ? 0 : 1).replace(".",",")+" "+units[i]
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
                            text: !meter.items.length ? "Пока нет запущенных приложений NoVPN" : meter.source==="none" ? "Счётчики недоступны" : "Собираю показания…"
                        }
                    }
                    RowLayout {
                        Body { text: "Последние 60 измерений" }
                        Txt { font.pixelSize: 12; color: win.sub; text: meter.source==="nft" ? "IPv4 и IPv6  ·  TCP и UDP" :
                            meter.source==="tcp" ? "Только открытые TCP-соединения" : "Нет данных" }
                    }
                }
                Body {
                    text: meter.source==="tcp" ? "Для учёта UDP и проверки выходного интерфейса нужны новые системные службы. Сейчас показана оценка по открытым TCP-сокетам." :
                          meter.source==="nft" && !meter.finalDevices ? "В версии 2.0 интерфейс указан до перенаправления трафика. Для точного измерения обновите службы." :
                          "Выберите процесс для отдельного графика. Игры в общей группе Steam учитываются вместе с клиентом."
                }
                ListView {
                    id: live; clip: true; Layout.fillHeight: true; Layout.fillWidth: true
                    model: meter.items; ScrollBar.vertical: ScrollBar {}
                    delegate: Rectangle {
                        required property var modelData
                        id: itemLive; objectName: "row-"+modelData.scope
                        width: live.width; height: 65; radius: 8
                        color: scope===modelData.scope ? win.tint : liveHover.hovered ? win.side : "transparent"
                        HoverHandler { id: liveHover; cursorShape: Qt.PointingHandCursor }
                        TapHandler { onTapped: scope=scope===modelData.scope ? "" : modelData.scope }
                        RowLayout {
                            anchors.fill: parent; anchors.margins: 11; spacing: 12
                            ColumnLayout {
                                Layout.fillWidth: true; Layout.preferredWidth: 1; spacing: 2
                                Txt { text: modelData.title; font.weight: Font.DemiBold; Layout.fillWidth: true }
                                Txt { text: modelData.torrent ? "Отдельный DNS  ·  1.1.1.1 и 1.0.0.1" : modelData.scope+(modelData.systemDns ? "   ·   DNS системы" : ""); font.pixelSize: 12; color: win.sub; Layout.fillWidth: true }
                            }
                            ColumnLayout {
                                Layout.preferredWidth: 137; spacing: 2
                                Txt { text: modelData.torrent ? "Только напрямую" : modelData.mode==="direct" ? "Напрямую" : modelData.mode==="vpn" ? "Система" : "Неизвестно"
                                    color: modelData.mode==="direct" ? win.mint : win.sub }
                                Txt { text: modelData.path || "Нет измерения"; font.pixelSize: 12; color: win.sub }
                            }
                            Txt { text: "↓  "+modelData.rx; color: win.blue; Layout.preferredWidth: 110 }
                            Txt { text: "↑  "+modelData.tx; color: win.mint; Layout.preferredWidth: 110 }
                        }
                    }
                }
            }

            PageScroll {
                visible: page===2 && browserView
                RowLayout {
                    Layout.fillWidth: true; spacing: 10
                    Body {
                        text: "Проверка выполняется локально. Версия движка сама по себе не определяет маршрут."
                    }
                    Btn {
                        objectName: "recheckBrowsers"
                        text: tasks.browsers ? "Проверка…" : "Проверить"
                        enabled: !tasks.browsers
                        onClicked: send("browsers")
                    }
                }
                Alert {
                    visible: browserUnavailable || (!browserRows.length && !tasks.browsers)
                    caution: browserUnavailable
                    message: browserUnavailable ? "Проверка недоступна. Проверьте версию служб и права на папку сеанса." :
                        "Нет отслеживаемых запусков. Полностью закройте приложение, включая трей, и откройте его через ярлык NoVPN."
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
                                visible: !!browserCard.reading; text: "График"; flatStyle: true
                                onClicked: { scope=browserCard.modelData.scope; browserView=false }
                            }
                        }
                        Body { text: browserCard.modelData.engine; color: win.ink }
                        Body {
                            text: "Правило «"+(browserCard.modelData.strict ? "Только напрямую" : "Напрямую")+"»   ·   " +
                                  (browserCard.modelData.warning ? "Обнаружен выход из группы" :
                                   browserCard.modelData.escaped ? "Повторная проверка…" : "Основной процесс в группе NoVPN")
                            color: browserCard.modelData.escaped ? win.warning : win.sub
                        }
                        Body {
                            text: browserCard.reading && browserCard.reading.observed ?
                                "Последний выход группы через "+browserCard.reading.observed+"   ·   "+browserCard.reading.age+" с назад" :
                                "Выходной интерфейс пока не измерен"
                        }
                        Alert {
                            visible: !!browserCard.modelData.warning || !!browserCard.modelData.tunnel
                            objectName: "browserWarning-"+browserCard.modelData.pid
                            caution: true
                            message: [browserCard.modelData.warning,browserCard.modelData.tunnel].filter(Boolean).join(" ")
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
                        text: observing ? "Наблюдатель Steam  ·  Rust" : meter.observer ? "Нет данных от наблюдателя NoVPN 2.1" : "Читаю данные службы…"
                    }
                    Txt { visible: observing; text: meter.observer==="events" ? "События системы" : "Резервный таймер"; color: win.sub; font.pixelSize: 13 }
                }
                Alert {
                    visible: !!meter.limited; caution: true
                    message: meter.observer==="invalid" ? "Не удалось прочитать данные службы. Проверьте версию NoVPN." : "Часть процессов не проверена. Для этих запусков NoVPN не меняет правила."
                }
                Box {
                    visible: !observing && !!meter.observer
                    Heading { text: localInstaller ? "Доступно обновление служб" : "Проверьте службу наблюдения" }
                    Body { text: localInstaller ?
                        "Сейчас установлена версия "+(core || "без номера")+". Для отслеживания запусков нужны службы 2.1. Закройте Steam перед обновлением." :
                        "Проверьте, запущена ли служба novpn-steam и включено ли отслеживание игр. Для просмотра цепочки процессов нужны компоненты 2.1." }
                    Btn {
                        text: localInstaller ? "К обновлению" : "К службам"; primary: true
                        onClicked: { page=localInstaller ? 7 : 3; if (page===3) checksPage.currentIndex=1 }
                    }
                }
                Box {
                    visible: observing && launches.length===0
                    Heading { text: "Сейчас нет обнаруженных игр" }
                    Body { text: "Запустите игру из Steam. Здесь появятся её AppID, цепочка процессов и выбранное правило. Интерфейс появится после отправки первых пакетов." }
                    Btn { text: "Правила игр"; onClicked: page=1 }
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
                                Heading { text: launchCard.game.title }
                                Txt { font.pixelSize: 12; color: win.sub; Layout.fillWidth: true
                                    text: "AppID "+(launchCard.game.appid || "не определён")+"   ·   Процессов игры  "+launchCard.game.count }
                            }
                            Btn { objectName: "gameGraph-"+launchCard.game.appid; visible: !!launchCard.game.graph
                                text: "График"; symbol: symbols[2]; onClicked: { scope=launchCard.game.key; launchView=false } }
                        }
                        Divider {}
                        RowLayout {
                            Layout.fillWidth: true; spacing: 12
                            ColumnLayout {
                                Layout.fillWidth: true; Layout.preferredWidth: 1; spacing: 3
                                Txt { text: "Маршрут"; color: win.sub; font.pixelSize: 12 }
                                Txt { text: launchCard.game.route; font.weight: Font.DemiBold; Layout.fillWidth: true
                                    color: launchCard.game.mode==="direct" ? win.mint : launchCard.game.issue ? win.warning : win.ink }
                                Body { text: launchCard.game.reason+(launchCard.game.systemDns ? " · DNS системы" : "") }
                            }
                            ColumnLayout {
                                Layout.fillWidth: true; Layout.preferredWidth: 1; spacing: 3
                                Txt { text: launchCard.game.shared ? "Выход всей группы" : "Выходной интерфейс"; font.pixelSize: 12; color: win.sub }
                                Txt { objectName: "device-"+launchCard.game.appid; text: launchCard.game.device || "Нет измерения"
                                    Layout.fillWidth: true; font.weight: Font.DemiBold; color: launchCard.game.device ? win.blue : win.sub }
                                Body { text: !launchCard.game.device ? (meter.finalDevices ? "Ждём трафик" : "Нужны счётчики 2.1") :
                                      launchCard.game.age>0 ? launchCard.game.age+" с назад" : "Сейчас" }
                            }
                        }
                        Alert {
                            visible: !!launchCard.game.issue || !!launchCard.game.degraded
                            caution: true
                            message: launchCard.game.status + (launchCard.game.wanted!==launchCard.game.route ? " Выбрано «"+launchCard.game.wanted+"»." : "")
                        }
                        Divider {}
                        Body { text: "Распознавание  ·  "+launchCard.game.evidence }
                        Body { visible: !!launchCard.game.chain; text: launchCard.game.chain; color: win.ink; font.weight: Font.Medium }
                        Body { text: launchCard.game.group; font.pixelSize: 12; wrapMode: Text.WrapAnywhere }
                    }
                }
                Body {
                    visible: observing && launches.length>0
                    text: "«Как в системе» зависит от подключения VPN. Исключения могут направить часть пакетов через другой интерфейс. У игр в общей группе Steam счётчик один."
                }
            }

            PageScroll {
                visible: page===3
                id: checksScroll
                RowLayout {
                    visible: checksPage.currentIndex!==3
                    Layout.fillWidth: true; spacing: 12
                    Metric { label: "С меткой NoVPN"; value: net.direct || "Нет данных"; accent: net.good ? win.mint : win.ink }
                    Metric { label: "Системный маршрут"; value: net.regular || "Нет данных" }
                    Metric { label: "DNS на адаптере"; value: net.dnsOk ? "Настроен" : "Проверьте"; accent: net.dnsOk ? win.mint : win.warning }
                }
                RowLayout {
                    id: checksPage
                    property int currentIndex: 0
                    onCurrentIndexChanged: checksScroll.contentItem.contentY=0
                    Btn { text: "Проверка связи"; selected: checksPage.currentIndex===0; onClicked: checksPage.currentIndex=0 }
                    Btn { text: "Службы"; selected: checksPage.currentIndex===1; onClicked: checksPage.currentIndex=1 }
                    Btn { objectName: "extraChecks"; text: "DNS и конфликты"; selected: checksPage.currentIndex===2; onClicked: checksPage.currentIndex=2 }
                    Btn {
                        objectName: "connectionTab"; text: "Приложения"; selected: checksPage.currentIndex===3
                        onClicked: checksPage.currentIndex=3
                    }
                }
                Box {
                    visible: checksPage.currentIndex===3
                    Heading { text: "Проверка соединения" }
                    Body { text: "Разовая проверка выбранного правила. Приложение не запустится, маршруты не изменятся." }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 12
                        ColumnLayout {
                            Layout.fillWidth: true; Layout.preferredWidth: 1; spacing: 4
                            Body { text: "Приложение" }
                            Choice {
                                id: testApp; objectName: "testApp"; Accessible.name: "Приложение для проверки"
                                Layout.fillWidth: true; Layout.preferredWidth: 1
                                enabled: !tasks.connection
                                model: ["Выбрать правило вручную"].concat(testApps.map(a=>a.title))
                                currentIndex: 1+testApps.findIndex(a=>a.key===testKey)
                                onActivated: function(index) { chooseTest(index ? testApps[index-1].key : "") }
                            }
                        }
                        ColumnLayout {
                            Layout.fillWidth: true; Layout.preferredWidth: 1; spacing: 4
                            Body { text: "Правило" }
                            Choice {
                                id: testMode; objectName: "testMode"; Accessible.name: "Правило теста"
                                property int manualMode: 0
                                Layout.fillWidth: true; Layout.preferredWidth: 1
                                enabled: !testEntry && !tasks.connection
                                model: testModes; currentIndex: testEntry ? testEntry.mode : manualMode
                                onActivated: function(index) { manualMode=index; connection=({}) }
                            }
                        }
                    }
                    Body {
                        visible: !!testEntry && changes[testKey]!==undefined
                        color: win.warning; text: "Есть несохранённые изменения. Проверяется действующее правило."
                    }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 10
                        Choice {
                            id: profileChoice; objectName: "testProfile"; Accessible.name: "Проверяемая служба"
                            Layout.preferredWidth: 195; model: testNames
                            enabled: !tasks.connection; onActivated: connection=({})
                        }
                        Field {
                            id: testHost; objectName: "testHost"; maximumLength: 253
                            visible: profileChoice.currentIndex===4
                            placeholderText: "Домен, например example.org"
                            enabled: !tasks.connection
                            onTextEdited: connection=({})
                        }
                        Body {
                            visible: profileChoice.currentIndex!==4
                            text: profileChoice.currentIndex===0 ? "Связь, магазин, загрузки" : testHosts[profileChoice.currentIndex] || ""
                        }
                        Btn {
                            objectName: "startConnection"; primary: !tasks.connection
                            text: tasks.connection ? "Остановить" : connection.title ? "Проверить снова" : "Проверить"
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
                        text: connection.cancelled ? "Проверка остановлена." :
                            profileChoice.currentIndex===4 ? "Укажите только публичное имя сайта без пути, порта или параметров. Проверяется HTTPS по IPv4." :
                            "Проверяется доступ к службе по IPv4. Вход в аккаунт и загрузка файлов не выполняются."
                    }
                    RowLayout {
                        visible: !!tasks.connection; Layout.fillWidth: true
                        BusyIndicator { running: visible; Layout.preferredWidth: 26; Layout.preferredHeight: 26 }
                        Body { text: "Проверяю DNS, соединение и выходной интерфейс…" }
                    }
                    Alert { visible: !!connection.error; caution: true; message: connection.error || "" }
                }
                Box {
                    visible: checksPage.currentIndex===3 && !!connection.title && !tasks.connection
                    RowLayout {
                        Layout.fillWidth: true
                        Rectangle { width: 9; height: 9; radius: 5; color: resultColor(connection.severity) }
                        Body {
                            objectName: "diagnosisTitle"; text: connection.title || ""; color: win.ink
                            font.pixelSize: 17; font.weight: Font.DemiBold
                        }
                        Txt { text: connection.time || ""; color: win.sub; font.pixelSize: 12 }
                    }
                    Body { text: connection.reason || "" }
                    Body {
                        visible: !!connection.rows?.length
                        text: "Проверка  ·  "+(connection.mode || "")+"     "+(connection.outputs?.length ?
                            "Измеренный выход  ·  "+connection.outputs.join(", ") : "Нет подтверждения от счётчиков")+
                            "     "+ms(connection.elapsedMs)
                        font.weight: Font.Medium
                    }
                    Divider {}
                    RowLayout {
                        Layout.fillWidth: true; visible: !!connection.rows?.length
                        Body { text: "Что проверяли"; Layout.preferredWidth: 150 }
                        Body { text: "Маршрут"; Layout.preferredWidth: 145 }
                        Body { text: "Результат"; Layout.preferredWidth: 168 }
                        Txt { text: "Время"; color: win.sub; horizontalAlignment: Text.AlignRight; Layout.preferredWidth: 80; font.pixelSize: 13 }
                    }
                    Repeater {
                        model: connection.rows || []
                        ColumnLayout {
                            id: measured; required property var modelData
                            Layout.fillWidth: true; spacing: 9
                            Divider {}
                            RowLayout {
                                Layout.fillWidth: true
                                Body { text: measured.modelData.title; color: win.ink; font.weight: Font.Medium; Layout.preferredWidth: 150 }
                                Body { text: measured.modelData.path; Layout.preferredWidth: 145 }
                                Body { text: measured.modelData.result; color: resultColor(measured.modelData.status)
                                    font.weight: Font.DemiBold; Layout.preferredWidth: 168 }
                                Txt { text: ms(measured.modelData.ms); Layout.preferredWidth: 80; horizontalAlignment: Text.AlignRight; font.pixelSize: 13 }
                            }
                        }
                    }
                    Divider {}
                    Body { text: "Что можно сделать"; color: win.blue; font.weight: Font.DemiBold }
                    Body { text: connection.action || ""; color: win.ink }
                    Btn {
                        id: expandedTests; objectName: "connectionDetails"; visible: !!connection.attempts?.length
                        checkable: true; flatStyle: true; fg: win.blue
                        text: checked ? "Скрыть подробности" : "Показать попытки и время ответа"
                    }
                    ColumnLayout {
                        Layout.fillWidth: true; visible: expandedTests.checked; spacing: 9
                        Body { text: "Время в строке включает все попытки. Службы проверяются параллельно. Интерфейс сокета определён по исходному адресу, итоговый выход всей проверки — по счётчикам группы." }
                        Repeater {
                            model: connection.attempts || []
                            ColumnLayout {
                                id: attempt; required property var modelData
                                readonly property var a: modelData
                                Layout.fillWidth: true; spacing: 3
                                Divider {}
                                Body { color: win.ink; text: attempt.a.target+"  ·  "+attempt.a.result+"  ·  "+ms(attempt.a.ms) }
                                Body { text: (attempt.a.device ? "Сокет "+attempt.a.device+"   " : "")+
                                     (attempt.a.dnsMs!==null ? "DNS "+ms(attempt.a.dnsMs)+"   " : "")+
                                     (attempt.a.tcpMs!==null ? "TCP "+ms(attempt.a.tcpMs)+"   " : "")+
                                     (attempt.a.tlsMs!==null ? "TLS "+ms(attempt.a.tlsMs)+"   " : "")+
                                     (attempt.a.queries ? "Запросов DNS — "+attempt.a.queries : "") }
                            }
                        }
                    }
                }
                Box {
                    visible: checksPage.currentIndex===0
                    Heading { text: "Сравнение подключений" }
                    Body { text: "Проверка запускается через novpn и viavpn. Системный маршрут зависит от вашего VPN. Контрольный узел не заменяет сервер игры." }
                    RowLayout {
                        Layout.fillWidth: true; spacing: 9
                        Choice { id: targetBox; model: ["1.1.1.1","9.9.9.9","8.8.8.8"]; Layout.preferredWidth: 150; enabled: !tasks.compare }
                        Btn { text: tasks.compare ? "Идёт тест…" : "Сравнить пинг"; primary: true; enabled: !tasks.compare && installed
                            onClicked: { external.kind="ping"; external.open() } }
                        Btn { objectName: "externalIP"; text: "Внешний IP"; enabled: !tasks.compare && installed
                            onClicked: { external.kind="ip"; external.open() } }
                    }
                    ColumnLayout {
                        visible: !!compared.kind && !tasks.compare
                        Layout.fillWidth: true; spacing: 10
                        Divider {}
                        Body { text: "Последняя проверка  ·  "+(compared.target || "") }
                        RowLayout {
                            Txt { text: "Напрямую"; color: win.mint; Layout.preferredWidth: 150 }
                            Body { text: compared.direct || ""; color: win.ink; font.weight: Font.DemiBold }
                        }
                        RowLayout {
                            Txt { text: "Как в системе"; color: win.sub; Layout.preferredWidth: 150 }
                            Body { text: compared.regular || ""; color: win.ink; font.weight: Font.DemiBold }
                        }
                    }
                }
                Box {
                    visible: checksPage.currentIndex===0
                    Heading { text: "Путь до конкретного адреса" }
                    Body { text: "Локальный запрос к ядру без отправки пакетов. Проверяет выбор интерфейса для IPv4 или IPv6, но не факт доставки." }
                    RowLayout {
                        Layout.fillWidth: true
                        Field { id: dest; text: "1.1.1.1"; maximumLength: 64; onTextEdited: routeLabel=""
                            onAccepted: send("route",{target:text}) }
                        Btn { objectName: "inspectRoute"; text: "Проверить путь"; enabled: !!dest.text.trim() && !tasks.route
                            onClicked: send("route",{target:dest.text}) }
                    }
                    Body { visible: !!routeLabel; text: routeLabel; font.weight: Font.DemiBold; color: win.ink }
                }
                Box {
                    visible: checksPage.currentIndex===1 || checksPage.currentIndex===2
                    Heading { text: checksPage.currentIndex===1 ? "Состояние компонентов" : "Проверки на компьютере" }
                    Body { visible: checksPage.currentIndex===2 && !details.length; text: tasks.advanced ? "Проверяю службы и правила…" : "Данные недоступны" }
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
                    Body { visible: checksPage.currentIndex===2; text: "Обнаруженный туннель сам по себе не мешает NoVPN. Сверьте выходной интерфейс и проверьте доступность нужного сервера." }
                }
            }

            PageScroll {
                visible: page===4
                Alert { visible: !advanced; caution: true; message: "Для переключения адаптера и правил доменов обновите службы NoVPN." }
                Btn { visible: localInstaller; text: installed ? "Обновить службы" : "Установить службы"; primary: true
                    enabled: serviceReady; onClicked: localSetup.open() }
                Box {
                    Heading { text: "Выход в интернет" }
                    Body { text: "NoVPN выбирает Ethernet или Wi-Fi с наименьшей метрикой. При равенстве сохраняется доступный текущий адаптер." }
                    RowLayout {
                        Btn { text: "Автоматически"; enabled: advanced && !busy; selected: autoIface
                            onClicked: { autoIface=true; dirty=true } }
                        Btn { text: "Закрепить адаптер"; enabled: advanced && !busy; selected: !autoIface
                            onClicked: { autoIface=false; dirty=true } }
                        Choice {
                            id: adapterChoice
                            visible: !autoIface
                            enabled: advanced && !busy && count>0
                            model: config.interfaces; currentIndex: config.interfaces.indexOf(iface)
                            displayText: currentIndex>=0 ? currentText : "Выберите адаптер"
                            onActivated: function(i) { iface=config.interfaces[i]; dirty=true }
                        }
                    }
                    Body { text: "Сейчас используется "+net.iface+". Новые соединения получат обновлённый путь. Старым может потребоваться перезапуск приложения." }
                }
                Box {
                    Heading { text: "Исключения по доменам" }
                    Body { text: "Адреса этих доменов пойдут по основной таблице маршрутов, даже для приложений NoVPN. Они могут пройти через VPN. Изменение затронет и другие сайты на тех же IP." }
                    TextArea {
                        id: domainInput; objectName: "domains"; Layout.fillWidth: true; Layout.preferredHeight: Math.min(160,Math.max(85,implicitHeight))
                        wrapMode: Text.Wrap; clip: true; padding: 11; font.pixelSize: 14
                        placeholderText: "Например, video.example.org и другие имена через пробел"
                        enabled: advanced && !busy; color: win.ink; placeholderTextColor: win.sub
                        background: Rectangle { radius: 8; color: win.paper; border.color: domainInput.activeFocus ? win.blue : win.line }
                        onTextChanged: if (!loadingDraft) { domainList=text; dirty=true }
                    }
                    Body { text: "До 32 полных имён без https:// и звёздочек. Адреса запрашиваются через системный DNS примерно каждые пять минут." }
                    Repeater {
                        model: config.records
                        ResultRow { required property var modelData; item: ({title:modelData.title,detail:modelData.detail,
                            value:modelData.stale ? "Ожидает DNS" : "Актуально",ok:!modelData.stale}) }
                    }
                }
                RowLayout {
                    visible: advanced || dirty
                    Layout.alignment: Qt.AlignRight
                    Btn { objectName: "resetDraft"; text: "Сбросить правки"; enabled: dirty && !busy; onClicked: setDraft(config,false) }
                    Btn { objectName: "configure"; text: "Применить к сети"; primary: true; enabled: advanced && dirty && !busy && (autoIface || config.interfaces.includes(iface))
                        onClicked: confirmNetwork.open() }
                }
            }

            PageScroll {
                visible: page===5
                Box {
                    Heading { text: "Профили запуска" }
                    Body { text: "Выбор профиля покажет все изменения до применения. Профиль хранит режимы ярлыков, DNS и игр." }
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
                                    Txt { text: modelData.title; font.pixelSize: 15; font.weight: Font.DemiBold; Layout.fillWidth: true }
                                    Body { text: modelData.detail }
                                }
                                Btn { text: "Удалить"; flatStyle: true; visible: !modelData.builtin; enabled: !busy && !pending
                                    onClicked: { deleteProfile.profile=modelData.title; deleteProfile.open() } }
                                Btn { objectName: "profile-"+modelData.title; text: "Выбрать"; enabled: !busy && !pending && installed; onClicked: send("profile",{name:modelData.title}) }
                            }
                        }
                    }
                    Divider {}
                    RowLayout {
                        Layout.fillWidth: true
                        Field { id: profileInput; objectName: "profileName"; placeholderText: "Название нового профиля"; maximumLength: 48 }
                        Btn { objectName: "saveProfile"; text: "Сохранить набор"; symbol: plus; primary: true; enabled: !!profileInput.text.trim() && !busy && !restoring
                            onClicked: { send("save",{name:profileInput.text.trim(),changes:changes}); profileInput.text="" } }
                    }
                    Body { visible: pending; text: "В новый профиль войдут и несохранённые изменения. Чтобы загрузить другой набор, сначала сохраните или отмените правки." }
                }
                Box {
                    Heading { text: "Резервные копии" }
                    Body { visible: dirty; text: "Чтобы восстановить копию, сначала примените или сбросьте изменения в разделе «Сеть»."; color: win.warning }
                    Body { text: "NoVPN хранит 20 последних копий. Экспорт включает действующие правила, профили и параметры сети. Сетевые настройки применяются отдельно." }
                    RowLayout {
                        Btn { text: "Экспорт JSON"; enabled: !busy && !pending; onClicked: send("export") }
                        Btn { text: "Восстановить из файла"; enabled: !busy && !pending && !dirty && installed; onClicked: send("restore") }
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
                                    Txt { text: modelData.title; font.weight: Font.Medium }
                                    Body { text: modelData.detail }
                                }
                                Btn { objectName: "restoreCopy"; text: "Восстановить"; enabled: !busy && !pending && !dirty && installed; onClicked: send("restore",{key:modelData.key}) }
                            }
                        }
                    }
                }
            }

            ColumnLayout {
                visible: page===6; Layout.fillHeight: true; Layout.fillWidth: true
                Layout.leftMargin: 27; Layout.rightMargin: 27; spacing: 12
                RowLayout {
                    Btn { text: "События приложения"; selected: !systemEvents; onClicked: systemEvents=false }
                    Btn { text: "Системные службы"; selected: systemEvents; onClicked: systemEvents=true }
                }
                ListView {
                    id: logs; Layout.fillWidth: true; Layout.fillHeight: true; clip: true
                    ScrollBar.vertical: ScrollBar {}
                    model: systemEvents ? systemLog : entries
                    delegate: ColumnLayout {
                        required property var modelData
                        width: logs.width-15; spacing: 6
                        Txt { text: modelData.detail; Layout.topMargin: 8; color: win.sub; font.pixelSize: 12 }
                        Body { text: modelData.title; color: win.ink; font.family: systemEvents ? "monospace" : win.font.family }
                        Divider { Layout.topMargin: 8 }
                    }
                    Body { visible: logs.count===0; anchors.centerIn: parent
                        text: tasks.journal ? "Загрузка…" : systemEvents ? "Нет доступных записей служб NoVPN" : "Событий пока нет" }
                }
                Body { text: systemEvents ? "До 60 записей из journalctl с правами текущего пользователя." : "До 150 локальных записей. Журнал не отправляется в GitHub." }
            }

            PageScroll {
                id: servicePage; visible: page===8
                Alert {
                    visible: pending || dirty || !!tasks.connection
                    caution: true; message: tasks.connection ? "Дождитесь окончания проверки соединения." : "Сохраните или отмените изменения перед обслуживанием."
                }
                Box {
                    RowLayout {
                        Layout.fillWidth: true; spacing: 15
                        ColumnLayout {
                            Layout.fillWidth: true; spacing: 5
                            Heading { text: "Файлы программы" }
                            Body { text: "Установленная версия   ·   "+(audit.tag || core || (installed ? "Не определена" : "Не обнаружена")) }
                        }
                        Btn {
                            objectName: "checkIntegrity"; text: tasks.integrity ? "Проверяю…" : "Проверить целостность"
                            primary: !audit.repairable; enabled: serviceReady
                            onClicked: { audit=({}); serviceError=""; send("integrity") }
                        }
                    }
                    Body {
                        visible: !audit.tag
                        text: "Сверим файлы приложения и служб с контрольными суммами. Настройки сети проверим отдельно. Для этой проверки не нужен интернет."
                    }
                    Divider { visible: !!audit.tag }
                    RowLayout {
                        visible: !!audit.tag; Layout.fillWidth: true
                        ColumnLayout {
                            Layout.fillWidth: true; spacing: 5
                            Txt {
                                objectName: "integrityResult"; Layout.fillWidth: true; font.weight: Font.DemiBold
                                color: audit.rows?.length || !audit.signed ? win.warning : win.mint
                                text: audit.tag ? "Проверено файлов — "+audit.count+"    ·    Замечаний — "+(audit.rows?.length || 0) : ""
                            }
                            Body { text: audit.signed ? "Подпись издателя подтверждена" : "Локальный список файлов" }
                        }
                        Btn {
                            objectName: "repairFiles"; text: "Восстановить"; primary: true
                            visible: !!audit.changed; enabled: serviceReady && !!audit.repairable
                            onClicked: repairPrompt.open()
                        }
                    }
                    Alert { visible: !!audit.warning; caution: true; message: audit.warning || "" }
                    Alert { visible: !!audit.message; message: audit.message || "" }
                    Body { visible: !!audit.settings; color: win.warning; text: "Сначала проверьте настройки сети. Восстановление файлов их не изменяет." }
                    Repeater {
                        model: audit.rows || []
                        RowLayout {
                            required property var modelData
                            Layout.fillWidth: true; spacing: 10
                            Body { text: modelData.title; color: win.ink }
                            Txt { text: modelData.value; color: win.warning; font.pixelSize: 13 }
                        }
                    }
                }
                Alert { visible: serviceError!==""; message: serviceError; caution: true }
                Box {
                    Heading { text: "Удаление NoVPN" }
                    Body { text: "Вернём исходные ярлыки и автозапуск текущего пользователя. Службы и сетевые правила NoVPN будут удалены для всех пользователей компьютера." }
                    ColumnLayout {
                        Layout.fillWidth: true; spacing: 2
                        RadioButton {
                            id: keepData; objectName: "keepData"; checked: true
                            text: "Сохранить настройки и резервные копии"
                            font.pixelSize: 14; palette.windowText: win.ink; palette.buttonText: win.ink
                        }
                        Body { Layout.leftMargin: 33; text: "Создадим копию активных правил для повторной установки." }
                        RadioButton {
                            id: eraseData; objectName: "eraseData"
                            text: "Удалить все данные NoVPN"
                            font.pixelSize: 14; palette.windowText: win.ink; palette.buttonText: win.ink
                        }
                        Body { Layout.leftMargin: 33; text: "Включая системные настройки, ваши профили, правила и резервные копии." }
                    }
                    Divider {}
                    RowLayout {
                        Layout.fillWidth: true
                        Body { text: "Сначала покажем, что изменится, и запросим подтверждение." }
                        Btn {
                            objectName: "removeSystem"; text: tasks.removalPlan ? "Проверяю…" : "Удалить NoVPN"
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
                    Heading { text: "Локальная сборка   "+version }
                    Body { text: "Контрольная сумма локального установщика совпадает. Перед запуском NoVPN проверит подпись из архива. Вход в GitHub не требуется." }
                    Btn { objectName: "localInstall"; text: installed ? "Обновить службы" : "Установить службы"; primary: true
                        enabled: serviceReady; onClicked: localSetup.open() }
                }
                Box {
                    RowLayout {
                        Layout.fillWidth: true
                        Image { source: "image://apps/logo"; sourceSize: Qt.size(48,48); Layout.rightMargin: 9 }
                        ColumnLayout {
                            Layout.fillWidth: true; spacing: 3
                            Heading { text: "NoVPN Desktop   "+version }
                            Body { text: "Системные компоненты   ·   "+(core || (installed ? "Установлены без номера версии" : "Не установлены")) }
                        }
                        Btn {
                            objectName: "checkRelease"; text: checking ? "Проверка…" : "Проверить"
                            primary: !release.newer || !release.archive; enabled: gh && !githubBusy
                            onClicked: send("release")
                        }
                    }
                    Divider {}
                    Heading { text: "Доступ к GitHub" }
                    Body {
                        objectName: "githubAccount"
                        visible: !release.error || checking
                        color: release.account && !checking ? win.mint : win.sub
                        text: checking ? "Проверяю аккаунт и доступ к 240n/NoVPN…" :
                              login.active ? "Подтвердите вход в браузере. NoVPN сам проверит доступ." :
                              release.account ? "@"+release.account+"   ·   Доступ к 240n/NoVPN подтверждён" :
                              gh ? "Войдите через браузер. Если вы уже вошли через GitHub CLI, нажмите «Проверить»." :
                              "Для входа нужен пакет github-cli. После установки нажмите F5. Также можно открыть релизы в браузере."
                    }
                    RowLayout {
                        Btn {
                            objectName: "githubLogin"
                            text: login.active ? "Отменить вход" : release.account ? "Сменить аккаунт" : "Войти через GitHub"
                            enabled: login.active || (gh && !githubBusy)
                            onClicked: login.active ? send("cancel-login") : auth.open()
                        }
                        Btn {
                            visible: !login.active
                            text: "Открыть релизы"; flatStyle: true
                            onClicked: Qt.openUrlExternally("https://github.com/240n/NoVPN/releases/latest")
                        }
                        Btn {
                            visible: login.active; text: "Страница входа"
                            onClicked: Qt.openUrlExternally("https://github.com/login/device")
                        }
                    }
                    Alert {
                        visible: login.active && !!login.code
                        message: "Введите код на github.com/login/device   "+(login.code || "")
                    }
                    Alert {
                        objectName: "releaseError"; visible: !!release.error && !checking
                        caution: true; message: release.error || ""
                    }
                }
                Alert {
                    objectName: "signatureError"; visible: !!release.proofError && !checking
                    caution: true
                    message: (release.proofError || "")+" Повторите проверку релиза кнопкой «Проверить»."
                }
                Box {
                    visible: !!release.tag && !login.active
                    Heading {
                        objectName: "releaseStatus"
                        text: release.newer ? "Доступна версия "+release.tag :
                              release.tag && core===release.tag ? "Установлена последняя версия "+release.tag :
                              "Обновлений нет"
                    }
                    Body {
                        visible: !!release.newer
                        color: savedZip.path ? win.mint : !release.archive ? win.warning : win.sub
                        text: tasks.download ? "Загружаю ZIP и проверяю подпись…" :
                              tasks.install ? "Проверяю установщик. Дождитесь системного окна." :
                              savedZip.path ? "Подпись ZIP и SHA-256 проверены. Архив сохранён без установки." :
                              !release.zipSigned ? "Нет подписи ZIP. Сохранение архива недоступно." :
                              !release.archive ? "Нет подходящего ZIP с контрольной суммой." :
                              "Перед сохранением ZIP в загрузках NoVPN проверит подпись архива и SHA-256."
                    }
                    RowLayout {
                        visible: !!release.newer
                        Btn {
                            objectName: "downloadZip"; visible: !!release.newer && !!release.archive
                            text: tasks.download ? "Загрузка…" : savedZip.path ? "Скачать ещё раз" : "Скачать ZIP"
                            primary: !savedZip.path
                            enabled: !githubBusy
                            onClicked: send("download",{tag:release.tag,accountId:release.accountId})
                        }
                        Btn {
                            visible: !!savedZip.folder && !tasks.download; text: "Открыть папку"; primary: true
                            onClicked: Qt.openUrlExternally(savedZip.folder)
                        }
                        Btn {
                            objectName: "installRelease"
                            visible: !!release.newer && !!release.available
                            text: "Проверить и установить"; enabled: serviceReady
                            onClicked: {
                                install.requested={tag:release.tag,accountId:release.accountId}
                                install.open()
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
                            text: !release.signed ? "Установщик без подписи. Установка заблокирована." :
                                  !release.canVerify ? "Файлы для установки неполные." :
                                  tasks.signature ? "Загружаю установщик для проверки без запуска…" :
                                  signatureOk ? "Подпись установщика "+release.tag+" подтверждена. Установка не запускалась." :
                                  !release.newer ? "Можно проверить подпись установщика этой версии на GitHub без переустановки." :
                                  "Подпись установщика можно проверить отдельно. При установке NoVPN проверит её снова."
                        }
                        Btn {
                            objectName: "verifyInstaller"; visible: !!release.canVerify
                            text: tasks.signature ? "Проверка…" : "Проверить подпись"
                            enabled: !githubBusy
                            onClicked: send("signature",{tag:release.tag,accountId:release.accountId})
                        }
                    }
                    Btn {
                        id: showNotes; visible: !!release.notes; checkable: true; flatStyle: true
                        text: checked ? "Скрыть описание" : "Что изменилось"
                    }
                    Body { visible: showNotes.checked && !!release.notes; text: release.notes || "" }
                }
                Box {
                    Heading { text: "Уведомления" }
                    RowLayout {
                        Layout.fillWidth: true
                        Body { text: "Проверять GitHub при запуске и каждые шесть часов, пока NoVPN открыт" }
                        Switch { checked: !!prefs.updates; enabled: gh || checked; Accessible.name: "Проверять обновления"
                            onClicked: send("preference",{key:"updates",value:checked}) }
                    }
                    Divider {}
                    RowLayout {
                        Layout.fillWidth: true
                        Body { text: "Сообщать, если режим отдельной группы игры Steam отличается от правила" }
                        Switch { checked: prefs.notifications!==false; Accessible.name: "Уведомлять о режиме игры"
                            onClicked: send("preference",{key:"notifications",value:checked}) }
                    }
                    Divider {}
                    RowLayout {
                        Layout.fillWidth: true
                        Body { text: "Предупреждать, если Electron или Chromium вышел из группы NoVPN или трафик замечен в туннеле" }
                        Switch { objectName: "browserAlerts"; checked: prefs.browserAlerts!==false
                            Accessible.name: "Уведомлять об отклонениях от прямого маршрута"
                            onClicked: send("preference",{key:"browserAlerts",value:checked}) }
                    }
                }
            }

            Divider {}
            RowLayout {
                Layout.fillWidth: true; Layout.margins: 15; Layout.leftMargin: 26; Layout.rightMargin: 26; spacing: 10
                Body {
                    text: busy ? (tasks.install ? "Дождитесь завершения обновления…" : "Сохраняю изменения…") : note ||
                          (pending ? "Несохранённых изменений: "+count+(restoring ? "   ·   Копия" : "") :
                          showProblem ? browserProblem.name+" · "+(browserProblem.warning || browserProblem.tunnel) :
                          page===0 ? "Показано "+rows.length+" из "+(category ? members.length : apps.length)+"   ·   Напрямую "+(category ? members : apps).filter(a=>a.mode>0).length :
                          page===1 ? "В библиотеке Steam: "+games.length :
                          page===2 ? "Групп процессов: "+meter.items.length :
                          page===4 && dirty ? "Настройки сети ещё не применены." :
                          !advanced ? "Для всех функций обновите системные службы через NoVPN-Linux.sh." :
                          "Закрытие окна не останавливает службы NoVPN.")
                    color: (note && error) || showProblem ? win.warning : win.sub; font.pixelSize: 13; maximumLineCount: 4
                }
                Btn { visible: showProblem; text: "Подробнее"; onClicked: { page=2; launchView=false; browserView=true; send("browsers") } }
                Btn { visible: !!note && !busy; symbol: cross; flatStyle: true; Accessible.name: "Закрыть сообщение"; onClicked: note="" }
                Btn { visible: localInstaller && page===0 && !pending && !note && !dirty; text: installed ? "Обновить службы" : "Установить службы"
                    enabled: !githubBusy; onClicked: localSetup.open() }
                Btn { objectName: "cancelButton"; visible: pending; text: "Отменить"; enabled: !busy; onClicked: clearPending() }
                Btn { objectName: "applyButton"; visible: rulePage || pending; text: "Применить"; enabled: pending && !busy; primary: true; onClicked: confirm.open() }
            }
        }
    }
}
