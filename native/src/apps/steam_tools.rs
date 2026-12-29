//! Shared by the unprivileged profile builder and the boot-time parser.
//! Reserve known Steam tool folders even during a partial download. A name
//! alone never authorizes a Proton exec or a direct connection.
pub fn reserved(name: &str) -> bool {
    matches!(
        name,
        "Steamworks Shared"
            | "SteamLinuxRuntime"
            | "Proton - Experimental"
            | "Proton Experimental"
            | "Proton Hotfix"
            | "Proton Next"
    ) || name.starts_with("SteamLinuxRuntime_")
        || name.strip_prefix("Proton ").is_some_and(|version| {
            let Some(number) = version.split_ascii_whitespace().next() else {
                return false;
            };
            number
                .split('.')
                .all(|piece| !piece.is_empty() && piece.bytes().all(|b| b.is_ascii_digit()))
        })
}
