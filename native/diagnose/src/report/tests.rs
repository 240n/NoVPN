use super::*;
use Check::*;
use Failure::*;

pub(super) type Outcome = Result<u16, Failure>;

pub(super) fn row(kind: Check, outcomes: &[Outcome]) -> ResultRow {
    let mut row = ResultRow::new(kind);
    for &result in outcomes {
        let mut a = Attempt::new("example.org");
        a.resolved = kind != Resolver
            && !matches!(result, Err(Dns | DnsTimeout | DnsRefused | Name | Deadline));
        a.dns_ms = a.resolved.then_some(8);
        a.elapsed = 19;
        a.result = result;
        row.attempts.push(a);
    }
    row
}

fn steam(
    mode: Mode,
    resolver: &[Outcome],
    cm: &[Outcome],
    store: Outcome,
    cdn: &[Outcome],
) -> Value {
    let mut rows = vec![row(Online, cm), row(Store, &[store]), row(Content, cdn)];
    if !resolver.is_empty() {
        rows.insert(0, row(Resolver, resolver));
    }
    let device = if mode == Mode::Vpn { "tun0" } else { "lan0" };
    build(
        mode,
        "steam",
        rows,
        Some(vec![device.into()]),
        "lan0",
        Duration::from_millis(32),
    )
}

const ONLINE: &[Outcome] = &[Ok(101)];
pub(super) const OK: Outcome = Ok(200);
const TIMEOUT: Outcome = Err(Timeout);
pub(super) const DNS_OK: &[Outcome] = &[Ok(0), Ok(0)];

#[test]
fn normal() {
    let d = steam(Mode::Direct, DNS_OK, ONLINE, OK, &[OK]);
    assert_eq!(d["severity"], "ok");
    assert_eq!(d["rows"][2]["result"], "WebSocket 101");
    assert_eq!(d["rows"][0]["result"], "3 из 3");
    assert_eq!(d["rows"][1]["result"], "Оба ответили");
    assert_eq!(d["elapsedMs"], 32);
}

#[test]
fn both_connection_nodes_fail_while_store_works() {
    let d = steam(Mode::System, &[], &[TIMEOUT, TIMEOUT], OK, &[OK]);
    assert_eq!(d["severity"], "error");
    assert_eq!(d["title"], "Магазин открывается, но нет связи со Steam");
    assert_eq!(d["rows"][1]["result"], "Оба не ответили");
}

#[test]
fn second_connection_node_succeeds() {
    let d = steam(Mode::Direct, DNS_OK, &[Err(Tcp), Ok(101)], OK, &[OK]);
    assert_eq!(d["severity"], "warning");
    assert_eq!(d["rows"][2]["ms"], 38);
    assert_eq!(d["rows"][2]["result"], "Ответил второй узел");
}

#[test]
fn store_failure_does_not_invalidate_online() {
    let d = steam(Mode::Direct, DNS_OK, ONLINE, Err(Status(403)), &[OK]);
    assert_eq!(d["rows"][2]["status"], "ok");
    assert_eq!(d["rows"][3]["result"], "HTTP 403");
    assert!(d["action"].as_str().unwrap().contains("отклонил запрос"));
    assert_eq!(d["severity"], "warning");
}

#[test]
fn second_content_node_succeeds() {
    let d = steam(Mode::Direct, DNS_OK, ONLINE, OK, &[TIMEOUT, OK]);
    assert_eq!(d["title"], "Резервный сервер загрузок доступен");
    assert_eq!(d["rows"][4]["status"], "warning");
    assert_eq!(d["attempts"].as_array().unwrap().len(), 6);
}

#[test]
fn both_content_nodes_fail() {
    let d = steam(
        Mode::Direct,
        DNS_OK,
        ONLINE,
        OK,
        &[TIMEOUT, Err(TlsTimeout)],
    );
    assert_eq!(d["title"], "Связь со Steam есть, загрузки не подтверждены");
    assert_eq!(d["rows"][4]["status"], "error");
    assert_eq!(d["rows"][3]["status"], "ok");
}

#[test]
fn content_only_dns_error() {
    let d = steam(Mode::Direct, DNS_OK, ONLINE, OK, &[Err(Name)]);
    assert_eq!(d["rows"][0]["result"], "2 из 3");
    assert_eq!(d["rows"][4]["result"], "Имя не найдено");
    assert_eq!(d["rows"][4]["path"], "Напрямую");
}

#[test]
fn failed_viavpn_never_recommends_or_sends_another_request() {
    let d = unavailable(Mode::Vpn, "steam", Tunnel);
    assert_eq!(d["severity"], "error");
    assert_eq!(d["mode"], "ViaVPN");
    assert_eq!(d["attempts"], json!([]));
    let blocked = steam(
        Mode::Vpn,
        &[],
        &[TIMEOUT, TIMEOUT],
        TIMEOUT,
        &[TIMEOUT, TIMEOUT],
    );
    assert_eq!(blocked["severity"], "error");
    assert_eq!(blocked["outputs"], json!(["tun0"]));
    assert_eq!(blocked["rows"][1]["path"], "ViaVPN");
}

#[test]
fn failed_primary_resolver() {
    let d = steam(Mode::Direct, &[Err(Dns), Ok(0)], ONLINE, OK, &[OK]);
    assert_eq!(d["title"], "Ответил только резервный DNS");
}

#[test]
fn silent_primary_resolver() {
    let d = steam(Mode::Strict, &[Err(DnsTimeout), Ok(0)], ONLINE, OK, &[OK]);
    assert_eq!(d["severity"], "warning");
    assert_eq!(d["rows"][1]["result"], "Только резервный");
    assert_eq!(d["attempts"][0]["result"], "DNS не ответил");
}

#[test]
fn direct_dns_probes_fail_but_cached_service_works() {
    let d = steam(
        Mode::Direct,
        &[Err(DnsRefused), Err(DnsRefused)],
        ONLINE,
        OK,
        &[OK],
    );
    assert_eq!(d["title"], "Проверьте серверы DNS");
    assert_eq!(d["severity"], "warning");
    assert_eq!(d["rows"][1]["status"], "error");
}

#[test]
fn both_resolvers_silent() {
    let d = steam(
        Mode::Strict,
        &[Err(DnsTimeout), Err(DnsTimeout)],
        &[Err(DnsTimeout)],
        Err(DnsTimeout),
        &[Err(DnsTimeout)],
    );
    assert_eq!(d["title"], "Не удалось получить адрес сервиса");
    assert_eq!(d["severity"], "error");
    assert_eq!(d["rows"][0]["result"], "0 из 3");
}

#[test]
fn two_independent_failures_stay_separate() {
    for mode in [Mode::Direct, Mode::Vpn] {
        let d = steam(mode, &[], &[TIMEOUT, TIMEOUT], TIMEOUT, &[TIMEOUT, TIMEOUT]);
        assert_eq!(d["severity"], "error");
        assert_eq!(d["mode"], mode.label());
        assert_eq!(d["rows"][2]["path"], mode.path());
        assert_eq!(d["attempts"].as_array().unwrap().len(), 5);
    }
}

#[test]
fn route_mismatch_and_unavailable_meter_are_distinct() {
    for (mode, device, level) in [
        (Mode::Direct, "tun0", "error"),
        (Mode::Vpn, "lan0", "error"),
        (Mode::Strict, "Другой интерфейс", "warning"),
        (Mode::System, "lan0", "ok"),
    ] {
        let d = build(
            mode,
            "host",
            vec![row(Site, &[OK])],
            Some(vec![device.into()]),
            "lan0",
            Duration::ZERO,
        );
        assert_eq!(d["severity"], level);
    }
    let d = build(
        Mode::Direct,
        "host",
        vec![row(Site, &[OK])],
        None,
        "lan0",
        Duration::ZERO,
    );
    assert_eq!(d["severity"], "warning");
    assert_eq!(d["outputs"], json!([]));
}

#[test]
fn tls_failure_and_wall_clock_deadline_have_separate_messages() {
    let d = steam(Mode::Direct, DNS_OK, ONLINE, OK, &[Err(Tls)]);
    assert_eq!(d["rows"][4]["result"], "Ошибка TLS");
    assert!(d["action"].as_str().unwrap().contains("сертификаты"));
    let e = steam(Mode::Direct, DNS_OK, ONLINE, Err(Deadline), &[OK]);
    assert!(e["title"].as_str().unwrap().contains("успели"));
    let f = steam(Mode::Strict, DNS_OK, ONLINE, Err(Binding), &[OK]);
    assert_eq!(f["severity"], "error");
    assert_eq!(f["title"], "Нет привязки");
}
