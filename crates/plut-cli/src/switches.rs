//! Rule switches from the config, the environment and the command line.

use std::collections::BTreeMap;

use plut_core::Config;

/// Rule switches, with `PLUT_ALL_RULES=1` turning every rule on. Development mode
/// shows what the scanner has before a rule's default is decided.
pub(crate) fn switches(config: &Config) -> BTreeMap<String, String> {
    switches_with(config, false)
}

/// Rule switches with an explicit `--all-rules` flag in addition to the environment.
pub(crate) fn switches_with(config: &Config, force_all: bool) -> BTreeMap<String, String> {
    switches_selected(config, force_all, &[], &[])
}

/// Rule switches with CLI test/skip selection.
pub(crate) fn switches_selected(
    config: &Config,
    force_all: bool,
    tests: &[String],
    skips: &[String],
) -> BTreeMap<String, String> {
    let all = force_all
        || std::env::var("PLUT_ALL_RULES").is_ok_and(|value| value == "1" || value == "true");

    let mut switches = if all || !tests.is_empty() {
        plut_rules::all_on()
    } else {
        config.rules.clone()
    };

    if !tests.is_empty() {
        for value in switches.values_mut() {
            "off".clone_into(value);
        }
        for id in tests {
            switches.insert(id.clone(), "on".to_owned());
        }
    }
    for id in skips {
        switches.insert(id.clone(), "off".to_owned());
    }

    switches
}

#[cfg(test)]
mod tests {
    use super::switches_selected;
    use plut_core::Config;

    #[test]
    fn tests_select_only_the_named_rules() {
        let config = Config::default();
        let switches = switches_selected(&config, false, &["GB201".to_owned()], &[]);
        assert_eq!(switches.get("GB201").map(String::as_str), Some("on"));
        assert_eq!(switches.get("GB101").map(String::as_str), Some("off"));
    }

    #[test]
    fn skips_turn_a_rule_off() {
        let config = Config::default();
        let switches = switches_selected(&config, false, &[], &["GB204".to_owned()]);
        assert_eq!(switches.get("GB204").map(String::as_str), Some("off"));
    }
}
