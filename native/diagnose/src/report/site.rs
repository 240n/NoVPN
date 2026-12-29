//! A valid TLS session, an HTTP status and a rendered page are different things.
//! A status is evidence that the remote HTTPS endpoint replied. It cannot
//! tell us what a browser with its own cookies, assets and scripts will show.
use super::{Attempt, Evidence, Failure, Mode, ResultRow, Verdict};
use serde_json::{json, Value};

const PAGE: &str = "Чтобы проверить загрузку страницы и вход, откройте сайт в браузере.";
const WORKS: &str = "Если страница открывается в браузере, менять DNS или маршрут не требуется.";

pub(super) fn decision(row: &ResultRow) -> Option<Verdict> {
    let head = row.attempts.last()?;
    let probe = row.get.as_ref().unwrap_or(head);
    let summary = if row.get.is_some() && probe.tls_ms.is_none() {
        format!(
            "HEAD — {}. GET не отправлен. {}.",
            head.label(),
            probe.label()
        )
    } else if row.get.is_some() {
        format!("HEAD — {}, GET — {}.", head.label(), probe.label())
    } else {
        format!("HEAD — {}.", head.label())
    };
    let Some(code) = probe.http_code() else {
        let why = probe.result.err()?;
        let title = if row.get.is_some() {
            "Не удалось завершить сравнение с GET"
        } else if probe.tls_ms.is_some() {
            "HTTPS работает, ответ HTTP не получен"
        } else {
            "Не удалось установить соединение HTTPS"
        };
        return Some(("error", title.into(), summary, why.tip().into()));
    };
    let (level, title, meaning, action) = match code {
        200..=299 => (
            "ok",
            "Сервер ответил по HTTPS",
            "NoVPN не открывал страницу в браузере.",
            PAGE,
        ),
        301 | 302 | 303 | 307 | 308 => (
            "ok",
            if row.get.is_some() {
                "Сервер ответил на GET перенаправлением"
            } else {
                "Сервер вернул перенаправление"
            },
            "Переход по ссылке не выполнялся.",
            PAGE,
        ),
        405 | 418 | 501 if row.get.is_none() => (
            "warning",
            "HTTPS работает, сервер отклонил HEAD",
            "Это ответ на служебный запрос. Страница в браузере может работать.",
            WORKS,
        ),
        401 | 403 => (
            "warning",
            "Сервер ограничил доступ",
            "Проверка выполнялась без входа в аккаунт.",
            Failure::Status(code).tip(),
        ),
        429 => (
            "warning",
            "Слишком много запросов",
            "Сервер ответил по HTTPS.",
            Failure::Status(code).tip(),
        ),
        500..=599 => (
            "warning",
            "Сервер сообщил об ошибке",
            "Соединение HTTPS установлено.",
            "Повторите проверку позже.",
        ),
        _ => (
            "warning",
            "Сервер ответил по HTTPS",
            "По этому ответу нельзя судить о загрузке страницы.",
            WORKS,
        ),
    };
    Some((
        level,
        title.into(),
        format!("{summary} {meaning}"),
        action.into(),
    ))
}

pub(super) fn rows(out: &mut Vec<Value>, mode: Mode, head: &Attempt, get: Option<&Attempt>) {
    let tls = head.tls_ms.zip(head.tcp_ms).map(|(t, c)| t + c);
    out.push(json!({"title":"Соединение HTTPS","path":mode.path(),"result":"TLS подтверждён","status":"ok","device":head.device,"ms":tls}));
    for (a, method) in std::iter::once((head, "HEAD")).chain(get.map(|g| (g, "GET"))) {
        let state = match a.result {
            Ok(_) => "ok",
            Err(Failure::Status(_)) => "warning",
            Err(_) => "error",
        };
        out.push(
            json!({"title":if a.tls_ms.is_none() {format!("До запроса {method}")} else {format!("Запрос {method}")},"path":mode.path(),"result":a.label(),
            "status":state,"device":a.device,"ms":a.http_ms}),
        );
    }
}

pub(super) fn annotate(report: &mut Value, row: &ResultRow, mode: Mode) {
    let Some(a) = row.attempts.last() else { return };
    report["canCompareGet"] = (row.get.is_none() && a.permits_comparison()).into();
    if report["severity"] == "error" || a.tls_ms.is_none() {
        return;
    }
    if !mode.marked() {
        match a.onward {
            Some(Evidence::Parallel) => {
                report["onward"] = "parallel".into();
                report["routeHint"]="Первый интерфейс — туннель. В это же время появилось прямое соединение с тем же адресом. Так может работать RUdirect. Связь между соединениями не подтверждена.".into();
            }
            Some(Evidence::Tunnel) => {
                report["onward"] = "tunnel".into();
                report["routeHint"]="Первый интерфейс — туннель. VPN может направлять часть сайтов напрямую. Дальнейший путь не установлен.".into();
            }
            None => (),
        }
    }
    if matches!(
        a.target.as_str(),
        "vk.ru:443" | "vk.com:443" | "www.vk.ru:443" | "www.vk.com:443"
    ) && matches!(
        row.get.as_ref().unwrap_or(a).http_code(),
        Some(200..=299 | 301 | 302 | 303 | 307 | 308 | 405 | 418 | 501)
    ) {
        report["siteHint"]="Если вместо ВК пустой экран, попробуйте мобильную версию в том же браузере. Одна из возможных причин — ошибка загрузки скриптов ВК (CORS).".into();
        report["vkMobile"] = true.into();
    }
}
