use super::tests::{row, Outcome, DNS_OK, OK};
use super::*;
use Check::*;
use Failure::*;

fn site(head: Outcome, get: Option<Outcome>) -> ResultRow {
    let mut r = row(Site, &[head]);
    let fill = |a: &mut Attempt| {
        a.target = "vk.ru:443".to_owned();
        if a.resolved {
            a.device = Some("tun0".into());
            a.tcp_ms = Some(3);
            if matches!(a.result, Ok(_) | Err(Status(_) | Protocol)) {
                a.tls_ms = Some(5);
                a.http_ms = Some(2);
                a.http_sent = true;
            }
        }
    };
    fill(&mut r.attempts[0]);
    r.get = get.map(|result| {
        let mut a = Attempt::new("vk.ru:443");
        a.resolved = true;
        a.result = result;
        a.elapsed = 13;
        fill(&mut a);
        a
    });
    r
}
fn view(row: ResultRow) -> Value {
    build(
        Mode::System,
        "host",
        vec![row],
        Some(vec!["tun0".into()]),
        "lan0",
        Duration::ZERO,
    )
}
#[test]
fn head_is_not_a_browser_or_a_connectivity_verdict() {
    for code in [405, 418, 501] {
        let v = view(site(Err(Status(code)), None));
        assert_eq!(v["severity"], "warning");
        assert_eq!(v["canCompareGet"], true);
        assert!(v["title"].as_str().unwrap().contains("HTTPS"));
        assert_eq!(v["rows"][1]["status"], "ok");
        assert_eq!(v["rows"][1]["ms"], 8);
        assert_eq!(v["rows"][2]["result"], format!("HTTP {code}"));
        assert_eq!(v["rows"][2]["ms"], 2);
        assert_eq!(v["rows"][2]["status"], "warning");
        assert_eq!(v["attempts"].as_array().unwrap().len(), 1);
        assert_eq!(v["attempts"][0]["method"], "HEAD");
        assert_eq!(v["attempts"][0]["httpStatus"], code);
        assert!(v["siteHint"].as_str().unwrap().contains("ВК"));
    }
}
#[test]
fn reject_automatic_and_inappropriate_comparisons() {
    for code in 300..=599 {
        let r = site(Err(Status(code)), None);
        assert_eq!(
            r.attempts[0].permits_comparison(),
            matches!(code, 405 | 418 | 501)
        );
    }
    for result in [
        OK,
        Ok(301),
        Err(Status(401)),
        Err(Status(403)),
        Err(Status(429)),
        Err(Status(503)),
        Err(Protocol),
        Err(Tls),
        Err(Timeout),
        Err(Dns),
        Err(Private),
    ] {
        let v = view(site(result, None));
        assert_ne!(v["canCompareGet"], true);
    }
    let mut r = site(Err(Status(418)), None);
    r.attempts[0].device = None;
    assert!(!r.attempts[0].permits_comparison());
    let mut r = site(Err(Status(418)), None);
    r.attempts[0].tls_ms = None;
    assert!(!r.attempts[0].permits_comparison());
    let r = site(Err(Status(418)), None);
    let v = build(
        Mode::System,
        "models",
        vec![r],
        None,
        "lan0",
        Duration::ZERO,
    );
    assert!(v.get("canCompareGet").is_none());
}
#[test]
fn a_redirect_is_not_a_rendered_page_and_get_is_not_another_lookup() {
    let v = view(site(Err(Status(418)), Some(Ok(302))));
    assert_eq!(v["severity"], "ok");
    assert_eq!(v["rows"][0]["result"], "1 из 1");
    assert_eq!(v["rows"][3]["result"], "HTTP 302");
    assert_eq!(v["rows"][3]["ms"], 2);
    assert_eq!(v["attempts"][1]["ms"], 13);
    assert_eq!(v["attempts"][1]["httpSent"], true);
    assert_eq!(v["attempts"][1]["dnsMs"], Value::Null);
    assert_eq!(v["attempts"][1]["queries"], 0);
    assert_eq!(v["attempts"][1]["method"], "GET");
    assert_eq!(v["attempts"][1]["target"], v["attempts"][0]["target"]);
    assert_eq!(v["canCompareGet"], false);
    assert!(v["reason"]
        .as_str()
        .unwrap()
        .contains("Переход по ссылке не выполнялся"));
    assert!(v["reason"].as_str().unwrap().contains("418"));
    assert_eq!(view(site(Err(Status(418)), Some(OK)))["severity"], "ok");
}
#[test]
fn a_failed_follow_up_is_preserved_including_safety_failures() {
    for (failure, level) in [
        (Status(418), "warning"),
        (Status(403), "warning"),
        (Status(429), "warning"),
        (Status(503), "warning"),
        (Tls, "error"),
        (Protocol, "error"),
        (Timeout, "error"),
        (Deadline, "warning"),
        (Route, "error"),
        (Binding, "error"),
        (Mark, "error"),
        (Tunnel, "error"),
    ] {
        let v = view(site(Err(Status(418)), Some(Err(failure))));
        assert_eq!(v["severity"], level, "{v}");
        assert_eq!(v["rows"][3]["result"], failure.description());
        assert_ne!(v["canCompareGet"], true);
    }
}
#[test]
fn first_interface_and_possible_split_are_not_final_exit_claims() {
    let with = |e| {
        let mut r = site(Err(Status(418)), Some(Ok(302)));
        r.attempts[0].onward = Some(e);
        r
    };
    for (e, tag) in [
        (Evidence::Tunnel, "tunnel"),
        (Evidence::Parallel, "parallel"),
    ] {
        let v = view(with(e));
        assert_eq!(v["onward"], tag);
        assert_eq!(v["outputs"], json!(["tun0"]));
        assert!(v["routeHint"].as_str().unwrap().contains("туннель"));
        let wrong = build(
            Mode::Direct,
            "host",
            vec![with(e)],
            Some(vec!["tun0".into()]),
            "lan0",
            Duration::ZERO,
        );
        assert_eq!(wrong["severity"], "error");
        assert!(wrong.get("routeHint").is_none());
        let ordinary = build(
            Mode::Direct,
            "host",
            vec![row(Resolver, DNS_OK), with(e)],
            Some(vec!["lan0".into()]),
            "lan0",
            Duration::ZERO,
        );
        assert!(ordinary.get("routeHint").is_none());
    }
    let mut other = site(OK, None);
    other.attempts[0].target = "vk.ru.example.org:443".to_string();
    assert!(view(other).get("siteHint").is_none());
    assert_eq!(view(site(OK, None))["vkMobile"], true);
    for code in [401, 403, 429, 500] {
        assert!(view(site(Err(Status(code)), None))
            .get("vkMobile")
            .is_none());
    }
    let v = view(site(Err(Tls), None));
    assert_eq!(v["severity"], "error");
    assert!(v.get("siteHint").is_none());
}
#[test]
fn successful_get_does_not_hide_dns_or_meter_warnings() {
    let r = || site(Err(Status(418)), Some(Ok(302)));
    let v = build(
        Mode::Direct,
        "host",
        vec![row(Resolver, &[Ok(0), Err(DnsTimeout)]), r()],
        Some(vec!["lan0".into()]),
        "lan0",
        Duration::ZERO,
    );
    assert_eq!(v["severity"], "warning");
    assert!(v["title"].as_str().unwrap().contains("DNS"));
    assert_eq!(v["rows"][4]["result"], "HTTP 302");
    let v = build(
        Mode::System,
        "host",
        vec![r()],
        None,
        "lan0",
        Duration::ZERO,
    );
    assert_eq!(v["severity"], "warning");
    assert!(v["outputs"].as_array().unwrap().is_empty());
}
