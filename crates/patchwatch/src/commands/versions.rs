use anyhow::Result;

/// Windows release tokens the KB picker understands. Kept broad on purpose: the
/// integrating UI renders these as a dropdown, and `poll --windows-version <token>`
/// accepts any token, so this list is a convenience, not a limit.
const FAMILIES: &[(&str, &[&str])] = &[
    (
        "windows 11",
        &["21h2", "22h2", "23h2", "24h2", "25h2", "26h1", "26h2"],
    ),
    ("windows 10", &["20h2", "21h1", "21h2", "22h2"]),
    ("windows server 2025", &["2025"]),
    ("windows server 2022", &["2022"]),
    ("windows server 2019", &["2019"]),
    ("windows server 2016", &["2016"]),
];

/// Prints the selectable Windows versions (optionally filtered by OS family) as
/// plain lines or JSON, so Asteroid can build the picker without hardcoding them.
pub fn run(family: Option<&str>, json: bool) -> Result<()> {
    let families: Vec<(&str, &[&str])> = match family.map(|f| f.to_ascii_lowercase()) {
        Some(wanted) => FAMILIES
            .iter()
            .filter(|(name, _)| name.contains(&wanted) || wanted.contains(name))
            .copied()
            .collect(),
        None => FAMILIES.to_vec(),
    };

    if json {
        let body = serde_json::json!({
            "families": families
                .iter()
                .map(|(name, versions)| serde_json::json!({
                    "family": name,
                    "versions": versions,
                }))
                .collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&body)?);
    } else {
        for (name, versions) in families {
            for v in versions {
                println!("{name}\t{v}");
            }
        }
    }
    Ok(())
}
