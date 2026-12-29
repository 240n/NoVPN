//! All verdicts, including partial success, are decided here. The GUI
//! only renders the result of this request and never switches a route.
mod site;
use crate::onward::Evidence;
use serde_json::{json, Value};
use std::io;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Direct,
    System,
    SystemDns,
    Strict,
    Vpn,
}
impl Mode {
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "direct" => Self::Direct,
            "system" => Self::System,
            "system-dns" => Self::SystemDns,
            "strict" => Self::Strict,
            "vpn" => Self::Vpn,
            _ => return None,
        })
    }
    pub fn marked(self) -> bool {
        matches!(self, Self::Direct | Self::SystemDns | Self::Strict)
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Direct => "Напрямую",
            Self::System => "Как в системе",
            Self::Vpn => "ViaVPN",
            Self::SystemDns => "Прямой · DNS системы",
            Self::Strict => "Только напрямую",
        }
    }
    pub fn dns(self) -> &'static str {
        match self {
            Self::Direct => "DNS NoVPN",
            Self::Strict => "Изолированный DNS",
            _ => "DNS системы",
        }
    }
    fn path(self) -> &'static str {
        match self {
            Self::System => "Как в системе",
            Self::Vpn => "ViaVPN",
            _ => "Напрямую",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Resolver,
    Online,
    Store,
    Content,
    Account,
    Site,
}
impl Check {
    fn name(self) -> &'static str {
        match self {
            Self::Resolver => "Серверы DNS",
            Self::Online => "Связь со Steam",
            Self::Store => "Магазин",
            Self::Content => "Загрузки",
            Self::Account => "Сайт авторизации",
            Self::Site => "Сайт сервиса",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Scope,
    Mark,
    Binding,
    Route,
    Tunnel,
    Private,
    Dns,
    DnsTimeout,
    DnsRefused,
    Name,
    NoAddress,
    Tcp,
    Timeout,
    TlsTimeout,
    Tls,
    Protocol,
    Status(u16),
    Deadline,
}
impl Failure {
    pub fn retry(self) -> bool {
        matches!(
            self,
            Self::Dns
                | Self::DnsTimeout
                | Self::Tcp
                | Self::Timeout
                | Self::TlsTimeout
                | Self::NoAddress
                | Self::Route
        )
    }
    pub fn dns_io(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::DnsTimeout,
            _ => Self::Dns,
        }
    }
    pub fn transport(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Timeout,
            io::ErrorKind::InvalidData => Self::Tls,
            _ => Self::Tcp,
        }
    }
    pub(crate) fn description(self) -> String {
        match self {
            Self::Scope => "Группа не подтверждена",
            Self::Mark => "Неверная метка",
            Self::Binding => "Нет привязки",
            Self::Route => "Нет нужного пути",
            Self::Tunnel => "Туннель не подтверждён",
            Self::Private => "Непубличный адрес",
            Self::Dns => "Ошибка DNS",
            Self::DnsTimeout => "DNS не ответил",
            Self::Name => "Имя не найдено",
            Self::DnsRefused => "Отказ DNS",
            Self::NoAddress => "Нет адреса IPv4",
            Self::Tcp => "Ошибка TCP",
            Self::Timeout => "Тайм-аут",
            Self::TlsTimeout => "Тайм-аут TLS",
            Self::Tls => "Ошибка TLS",
            Self::Protocol => "Неожиданный ответ",
            Self::Deadline => "Время истекло",
            Self::Status(code) => return format!("HTTP {code}"),
        }
        .to_string()
    }
    fn tip(self) -> &'static str {
        match self {
            Self::Scope | Self::Mark | Self::Binding =>
                "Проверьте службы и версию компонентов NoVPN. Другой маршрут не использовался.",
            Self::Tunnel => {
                "Проверьте подключение VPN и повторите тест. Автоматического перехода на прямой выход нет."
            }
            Self::Private => {
                "Проверьте имя и настройки DNS. Подключение к локальному или служебному адресу не выполнялось."
            }
            Self::Route => {
                "Проверьте выбранный адаптер, маршрут и исключения NoVPN."
            }
            Self::Name | Self::NoAddress => {
                "Уточните имя и доступность IPv4. Приложение может также использовать IPv6."
            }
            Self::Dns | Self::DnsTimeout | Self::DnsRefused => {
                "Сначала проверьте DNS выбранного маршрута. Тест не переключает DNS на другой выход."
            }
            Self::Tls => {
                "Проверьте время системы и доверенные сертификаты. Не отключайте проверку TLS."
            }
            Self::Status(401 | 403) => {
                "Сервис отклонил запрос. Это не доказывает блокировку сети. Проверьте вход в приложение."
            }
            Self::Status(429) => {
                "Сервис ограничил частоту запросов. Повторите проверку позже."
            }
            Self::Status(405) => {
                "Сервер не поддерживает проверку HEAD. Откройте страницу в клиенте."
            }
            Self::Status(_) | Self::Protocol => {
                "Сервер ответил, но проверка не пройдена. Уточните адрес и состояние сервиса."
            }
            _ => "Проверьте сеть и повторите тест. Одиночный тайм-аут не доказывает блокировку.",
        }
    }
}
pub struct Attempt {
    target: String,
    pub device: Option<String>,
    pub dns_ms: Option<u64>,
    pub tcp_ms: Option<u64>,
    pub tls_ms: Option<u64>,
    pub http_ms: Option<u64>,
    pub http_sent: bool,
    pub onward: Option<Evidence>,
    pub resolved: bool,
    pub queries: u32,
    result: Result<u16, Failure>,
    elapsed: u64,
}
impl Attempt {
    pub fn new(target: &str) -> Self {
        Self {
            target: target.to_owned(),
            device: None,
            dns_ms: None,
            tcp_ms: None,
            tls_ms: None,
            http_ms: None,
            http_sent: false,
            onward: None,
            resolved: false,
            queries: 0,
            result: Err(Failure::Deadline),
            elapsed: 0,
        }
    }
    pub fn finish(&mut self, at: Instant, result: Result<u16, Failure>) {
        self.elapsed = at.elapsed().as_millis() as u64;
        self.result = result;
    }
    fn label(&self) -> String {
        match self.result {
            Ok(0) => "Есть ответ".to_string(),
            Ok(101) => "WebSocket 101".to_string(),
            Ok(code) => format!("HTTP {code}"),
            Err(e) => e.description(),
        }
    }
    fn http_code(&self) -> Option<u16> {
        match self.result {
            Ok(code @ 200..=599) | Err(Failure::Status(code @ 200..=599)) => Some(code),
            _ => None,
        }
    }
    pub fn permits_comparison(&self) -> bool {
        self.tls_ms.is_some()
            && self.http_ms.is_some()
            && self.http_sent
            && self.device.is_some()
            && matches!(self.result, Err(Failure::Status(405 | 418 | 501)))
    }
    fn detail(&self, method: Option<&str>) -> Value {
        json!({"target":self.target,"result":self.label(),"ok":self.result.is_ok(),"ms":self.elapsed,"dnsMs":self.dns_ms,"tcpMs":self.tcp_ms,"tlsMs":self.tls_ms,"device":self.device,"queries":self.queries,
            "method":method, "httpMs":self.http_ms,"httpStatus":self.http_code(),
            "httpSent":matches!(method,Some("HEAD" | "GET")).then_some(self.http_sent)})
    }
}
pub struct ResultRow {
    pub kind: Check,
    pub attempts: Vec<Attempt>,
    // A follow-up uses the same address. It is not a DNS lookup or a failover.
    pub get: Option<Attempt>,
}
impl ResultRow {
    pub fn new(kind: Check) -> Self {
        Self {
            kind,
            attempts: Vec::new(),
            get: None,
        }
    }
    pub fn failed(kind: Check, error: Failure) -> Self {
        let mut a = Attempt::new(kind.name());
        a.result = Err(error);
        Self {
            kind,
            attempts: vec![a],
            get: None,
        }
    }
    pub(crate) fn ok(&self) -> bool {
        self.attempts.iter().any(|a| a.result.is_ok())
    }
    fn partial(&self) -> bool {
        self.ok() && self.attempts.iter().any(|a| a.result.is_err())
    }
    fn error(&self) -> Failure {
        self.attempts
            .iter()
            .rev()
            .find_map(|a| a.result.err())
            .unwrap_or(Failure::Deadline)
    }
    fn label(&self) -> String {
        let Some(last) = self.attempts.last() else {
            return Failure::Deadline.description();
        };
        if self.kind == Check::Resolver && self.attempts.len() == 2 {
            return match (self.attempts[0].result.is_ok(), last.result.is_ok()) {
                (true, true) => "Оба ответили",
                (true, false) => "Только основной",
                (false, true) => "Только резервный",
                (false, false) => "Оба не прошли",
            }
            .to_string();
        }
        if self.partial() {
            return "Ответил второй узел".to_string();
        }
        if self.attempts.len() == 2
            && !self.ok()
            && self.attempts.iter().all(|a| {
                matches!(
                    a.result,
                    Err(Failure::Timeout | Failure::Tcp | Failure::TlsTimeout)
                )
            })
        {
            return "Оба не ответили".to_string();
        }
        last.label()
    }
}
pub fn unavailable(mode: Mode, profile: &str, error: Failure) -> Value {
    json!({"schema":1,"profile":profile,"mode":mode.label(),"severity":"error","title":error.description(),
    "reason":"Выбранный путь нельзя подтвердить. Внешние проверки не выполнялись.","action":error.tip(),"rows":[],"attempts":[],"outputs":[],"elapsedMs":0})
}
type Verdict = (&'static str, String, String, String);
fn decision(rows: &[ResultRow], mismatch: bool) -> Verdict {
    let result = |s, t: &str, r: &str, a: &str| (s, t.to_owned(), r.to_owned(), a.to_owned());
    let by = |k| rows.iter().find(|r| r.kind == k);
    if mismatch {
        return result(
            "error",
            "Измеренный выход отличается от правила",
            "Счётчики тестовой группы показали другой интерфейс. Возможны исключения или смена сети.",
            "Сверьте исключения NoVPN и состояние VPN. Правила приложения не менялись.",
        );
    }
    let public: Vec<_> = rows.iter().filter(|r| r.kind != Check::Resolver).collect();
    if let Some(error) = public
        .iter()
        .flat_map(|r| r.attempts.iter().chain(&r.get))
        .filter_map(|a| a.result.err())
        .find(|why| {
            matches!(
                why,
                Failure::Scope
                    | Failure::Mark
                    | Failure::Binding
                    | Failure::Tunnel
                    | Failure::Route
            )
        })
    {
        return result(
            "error",
            &error.description(),
            "Условия маршрута изменились во время проверки. Данные могут быть неполными.",
            error.tip(),
        );
    }
    if public.iter().any(|r| {
        r.attempts
            .iter()
            .chain(&r.get)
            .any(|a| a.result == Err(Failure::Deadline))
    }) {
        return result(
            "warning",
            "Не все проверки успели завершиться",
            "Время ожидания истекло. Ниже показаны доступные результаты.",
            Failure::Deadline.tip(),
        );
    }
    if public
        .iter()
        .all(|r| r.attempts.iter().all(|a| !a.resolved))
    {
        let why = public.first().map_or(Failure::Deadline, |r| r.error());
        return result(
            "error",
            "Не удалось получить адрес сервиса",
            &format!(
                "{}. Доступность самого сервера не подтверждена.",
                why.description()
            ),
            why.tip(),
        );
    }
    if let Some(r) = by(Check::Online).filter(|r| !r.ok()) {
        let store = by(Check::Store).is_some_and(ResultRow::ok);
        let reason = if r.attempts.len() > 1 {
            "Связь с обоими проверенными узлами Steam не установлена. Другие узлы могут работать."
        } else {
            "Узел Steam не подтвердил открытие WebSocket. Проверка не входила в аккаунт."
        };
        return result(
            "error",
            if store {
                "Магазин открывается, но нет связи со Steam"
            } else {
                "Не удалось подтвердить связь со Steam"
            },
            reason,
            r.error().tip(),
        );
    }
    let website = by(Check::Site).and_then(site::decision);
    if let Some(verdict @ ("warning" | "error", ..)) = website {
        return verdict;
    }
    if let Some(r) = public.iter().find(|r| !r.ok() && r.kind != Check::Site) {
        let why = r.error();
        let (severity, title) = match r.kind {
            Check::Content => ("warning", "Связь со Steam есть, загрузки не подтверждены"),
            Check::Store => ("warning", "Узел связи работает, магазин не прошёл проверку"),
            _ => ("error", "Сервис не прошёл проверку"),
        };
        return result(
            severity,
            title,
            &format!(
                "{} · {}. Подробности приведены ниже.",
                r.kind.name(),
                r.label()
            ),
            why.tip(),
        );
    }
    if let Some(r) = by(Check::Resolver).filter(|r| r.attempts.iter().any(|a| a.result.is_err())) {
        return result(
            "warning",
            if r.partial() && r.attempts[0].result.is_err() {
                "Ответил только резервный DNS"
            } else {
                "Проверьте серверы DNS"
            },
            "Сервис доступен, но отдельные проверки DNS не прошли. Часть адресов могла сохраниться в кэше.",
            "Проверьте DNS этого маршрута. Его настройки не изменялись.",
        );
    }
    if let Some(r) = public.iter().find(|r| r.partial()) {
        let title = if r.kind == Check::Content {
            "Резервный сервер загрузок доступен"
        } else {
            "Второй узел связи Steam ответил"
        };
        return result(
            "warning",
            title,
            "Первый узел не прошёл проверку. Второй ответил по тому же правилу.",
            "Менять правило не требуется. Конкретный сервер выбирает сам клиент Steam.",
        );
    }
    if let Some(verdict) = website {
        return verdict;
    }
    result(
        "ok",
        "Все проверенные службы ответили",
        if by(Check::Online).is_some() {
            "Ответили узел связи, магазин и сервер загрузок. Вход в Steam, загрузка игры и подключение к матчу не проверялись."
        } else {
            "Проверена защищённая связь с сайтом. Авторизация и загрузка файлов не выполнялись."
        },
        "Для проверенных адресов менять правило не требуется.",
    )
}
pub fn build(
    mode: Mode,
    profile: &str,
    rows: Vec<ResultRow>,
    observation: Option<Vec<String>>,
    wan: &str,
    elapsed: Duration,
) -> Value {
    let observed = observation.unwrap_or_default();
    let mismatch = observed.iter().any(|d| {
        d != "Другой интерфейс" && ((mode.marked() && d != wan) || (mode == Mode::Vpn && d == wan))
    });
    let (severity, title, reason, action) = decision(&rows, mismatch);
    let unknown = observed.is_empty() || observed.iter().any(|d| d == "Другой интерфейс");
    let (severity, title, reason, action) = if unknown && severity == "ok" && profile == "host" {
        (
            "warning",
            title,
            format!("{reason} Счётчики не подтвердили интерфейс проверки."),
            "Проверьте службу статистики и повторите тест.".to_owned(),
        )
    } else if unknown && severity == "ok" {
        (
            "warning",
            "Службы ответили, выход не подтверждён".to_owned(),
            "Счётчики тестовой группы не подтвердили все выходные интерфейсы.".to_owned(),
            "Проверьте службу статистики и повторите тест.".to_owned(),
        )
    } else {
        (severity, title, reason, action)
    };
    let services: Vec<_> = rows
        .iter()
        .filter(|r| r.kind != Check::Resolver)
        .flat_map(|r| &r.attempts)
        .collect();
    let total = services.len();
    let resolved = services.iter().filter(|a| a.resolved).count();
    let dns_ms = services.iter().filter_map(|a| a.dns_ms).max();
    let mut list = vec![
        json!({"title":"Получение адресов","path":mode.dns(),"result":format!("{resolved} из {total}"),"status":if resolved==total{"ok"}else if resolved>0{"warning"}else{"error"},"ms":dns_ms,"device":""}),
    ];
    let mut attempts = Vec::new();
    for row in &rows {
        let last = row.attempts.last();
        let method = match row.kind {
            Check::Resolver => None,
            Check::Online => Some("WebSocket"),
            _ => Some("HEAD"),
        };
        attempts.extend(row.attempts.iter().map(|a| a.detail(method)));
        if row.kind == Check::Site {
            if let Some(head) = last.filter(|a| a.tls_ms.is_some()) {
                site::rows(&mut list, mode, head, row.get.as_ref());
                if let Some(get) = &row.get {
                    attempts.push(get.detail(Some("GET")));
                }
                continue;
            }
        }
        let status = if row.partial() {
            "warning"
        } else if row.ok() {
            "ok"
        } else {
            "error"
        };
        let ms = row.attempts.iter().map(|a| a.elapsed).sum::<u64>();
        list.push(json!({"title":row.kind.name(),"path":mode.path(),"status":status,"result":row.label(),"ms":ms,"device":last.and_then(|a|a.device.as_ref())}));
    }
    let mut report = json!({"schema":1,"profile":profile,"mode":mode.label(),"severity":severity,"title":title,"reason":reason,"action":action,"rows":list,"attempts":attempts,"outputs":observed,"elapsedMs":elapsed.as_millis() as u64});
    if profile == "host" && !mismatch {
        if let Some(row) = rows.iter().find(|r| r.kind == Check::Site) {
            site::annotate(&mut report, row, mode);
        }
    }
    report
}

#[cfg(test)]
mod site_tests;
#[cfg(test)]
mod tests;
