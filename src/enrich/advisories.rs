//! Published advisories mentioning the hardware on the site, through
//! vuln.mlab.sh.
//!
//! This produces a **reading list, never a verdict**. Two properties of the
//! upstream data make anything stronger dishonest:
//!
//! * NVD catalogues Ubiquiti products at **exact pinned versions**, not
//!   ranges. A CVE says "affects 7.2.95" and nothing about 7.2.94, so an
//!   installed version that does not match tells you nothing.
//! * Several recent entries carry **no product metadata at all**: the model
//!   appears only in the English prose.
//!
//! So matching is on product identity, and an empty result means "no advisory
//! names this model", which is not the same as "this model is unaffected".
//! Naming the model is not a verdict either: only an advisory whose CPE data
//! for that exact model covers the installed firmware [`Verdict::Applies`];
//! the rest are a reading list, shown as one, never counted as exploited.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::enrich::{cache_dir, now, read_cache, write_cache};
use crate::ui;

const ENDPOINT: &str = "https://vuln.mlab.sh/api/v1/cve";

/// The vendor's advisory list moves slowly; a day is plenty.
const TTL_SECONDS: i64 = 24 * 3600;

/// The corpus holds a few dozen entries for this vendor, so one page covers it.
const PAGE: u32 = 100;

/// Multi-word queries are ANDed upstream and match nothing, so each term is
/// asked for separately and the results merged by id.
const TERMS: [&str; 2] = ["ubiquiti", "unifi"];

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Advisory {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub published: String,
    #[serde(default)]
    pub cvss_score: Option<f64>,
    #[serde(default)]
    pub cvss_severity: Option<String>,
    #[serde(default)]
    pub epss_score: Option<f64>,
    #[serde(default)]
    pub in_kev: bool,
    #[serde(default)]
    pub affected_products: Vec<String>,
    /// NVD's configuration tree, bounds intact. Empty when the record came
    /// from a source without one: then the installed firmware cannot be checked.
    #[serde(default)]
    pub cpe_matches: Vec<CpeMatch>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct CpeMatch {
    pub criteria: String,
    #[serde(default)]
    pub vulnerable: bool,
    pub version_start_including: Option<String>,
    pub version_start_excluding: Option<String>,
    pub version_end_including: Option<String>,
    pub version_end_excluding: Option<String>,
}

/// What an advisory naming the model says about the installed firmware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// A match for this model covers this firmware.
    Applies,
    /// The model is named, but no match decides this firmware: no CPE data for
    /// the model, no bound, a bound that is not a version, or a pin to another
    /// version (NVD pins the version a report was written against, which says
    /// nothing about the others).
    Unchecked,
    /// Every match for this model is a range this firmware is outside.
    Excluded,
}

/// Judge one advisory against a model and its installed firmware, the way
/// mlab-mikrotik's `assess` does: a pin must equal, a range must hold on every
/// bound, and anything that cannot be decided is never a finding.
pub fn assess(a: &Advisory, model: &str, firmware: &str) -> Verdict {
    let needle = normalize(model);
    let mut decided = false;
    let mut unclear = firmware.is_empty();
    for m in a
        .cpe_matches
        .iter()
        .filter(|m| m.vulnerable && product_is(&m.criteria, &needle))
    {
        decided = true;
        if firmware.is_empty() {
            break;
        }
        if let Some(pin) = m
            .criteria
            .split(':')
            .nth(5)
            .filter(|v| !matches!(*v, "" | "*" | "-"))
        {
            // A pin of `6.6.65` covers every build of it (`6.6.65.15248`); an
            // installed version shorter than the pin is never padded to match.
            let depth = pin.split('.').count();
            let installed: Vec<&str> = firmware.split('.').take(depth).collect();
            if compare(&installed.join("."), pin) == Ordering::Equal {
                return Verdict::Applies;
            }
            unclear = true;
            continue;
        }
        let bounds: Vec<(&str, &String)> = [
            (">=", &m.version_start_including),
            (">", &m.version_start_excluding),
            ("<=", &m.version_end_including),
            ("<", &m.version_end_excluding),
        ]
        .into_iter()
        .filter_map(|(l, v)| v.as_ref().map(|v| (l, v)))
        .collect();
        if bounds.is_empty() || bounds.iter().any(|(_, b)| !is_version(b)) {
            unclear = true;
            continue;
        }
        if bounds.iter().all(|(l, b)| {
            let o = compare(firmware, b);
            match *l {
                ">=" => o != Ordering::Less,
                ">" => o == Ordering::Greater,
                "<=" => o != Ordering::Greater,
                _ => o == Ordering::Less,
            }
        }) {
            return Verdict::Applies;
        }
    }
    if !decided || unclear {
        Verdict::Unchecked
    } else {
        Verdict::Excluded
    }
}

/// Whether a CPE names exactly this model (`…:ui:udm_pro_firmware:…` for
/// `UDM Pro`), not merely one whose name starts the same (`udm_pro_se`).
fn product_is(criteria: &str, needle: &str) -> bool {
    let product = criteria.split(':').nth(4).unwrap_or_default();
    !needle.is_empty() && normalize(product.trim_end_matches("_firmware")) == needle
}

fn is_version(s: &str) -> bool {
    !s.is_empty()
        && s.split('.')
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

fn compare(a: &str, b: &str) -> Ordering {
    crate::enrich::firmware::compare(a, b)
}

/// The advisories naming one device's model, split by the installed firmware.
#[derive(Default)]
pub struct ForDevice<'a> {
    /// Cover the installed firmware: findings.
    pub applies: Vec<&'a Advisory>,
    /// Name the model, firmware not checked: a reading list.
    pub unchecked: Vec<&'a Advisory>,
}

pub fn for_device<'a>(list: &'a [Advisory], model: &str, firmware: &str) -> ForDevice<'a> {
    let mut out = ForDevice::default();
    for a in matching(list, &[model.to_string()]) {
        match assess(a, model, firmware) {
            Verdict::Applies => out.applies.push(a),
            Verdict::Unchecked => out.unchecked.push(a),
            Verdict::Excluded => {}
        }
    }
    out
}

impl Advisory {
    /// Everything a model name could appear in.
    fn haystack(&self) -> String {
        format!("{} {}", self.description, self.affected_products.join(" "))
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Cache {
    #[serde(default)]
    fetched: i64,
    #[serde(default)]
    items: Vec<Advisory>,
}

fn cache_path() -> PathBuf {
    cache_dir().join("advisories-ubiquiti.json")
}

/// What a load attempt produced, so the caller can be precise about it.
#[derive(Default)]
pub struct Outcome {
    pub items: Vec<Advisory>,
    /// True when the list came from the network rather than the cache.
    pub fetched: bool,
    pub error: Option<String>,
}

/// The advisory list, from cache when fresh, from the service otherwise.
pub async fn load(allow_web: bool) -> Outcome {
    let mut out = Outcome::default();

    if let Some(c) = read_cache::<Cache>(&cache_path()) {
        if !c.items.is_empty() && now() - c.fetched < TTL_SECONDS {
            out.items = c.items;
            return out;
        }
    }
    if !allow_web {
        return out;
    }

    let http = match reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("mlab-unifi/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            out.error = Some(e.to_string());
            return out;
        }
    };

    let spinner = ui::Spinner::start("Fetching advisories from vuln.mlab.sh");
    let mut seen = BTreeSet::new();
    let mut items: Vec<Advisory> = Vec::new();

    for term in TERMS {
        match fetch(&http, term).await {
            Ok(page) => {
                for a in page {
                    if seen.insert(a.id.clone()) {
                        items.push(a);
                    }
                }
            }
            Err(e) => {
                out.error = Some(e);
                break;
            }
        }
    }
    spinner.clear();

    if !items.is_empty() {
        out.fetched = true;
        let _ = write_cache(
            &cache_path(),
            &Cache {
                fetched: now(),
                items: items.clone(),
            },
        );
        out.items = items;
    }
    out
}

async fn fetch(http: &reqwest::Client, term: &str) -> Result<Vec<Advisory>, String> {
    let resp = http
        .get(ENDPOINT)
        .query(&[("q", term), ("limit", &PAGE.to_string())])
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.status().is_success() {
        return Err(format!("vuln.mlab.sh answered {}", resp.status().as_u16()));
    }

    let body: Value = resp.json().await.map_err(|e| e.to_string())?;
    let list = body.get("cves").cloned().unwrap_or(Value::Null);
    serde_json::from_value(list).map_err(|e| e.to_string())
}

/// Advisories naming any of `models`.
///
/// Both sides are compared as lowercase alphanumerics, so `U6-LR` finds
/// `U6-LR`, `u6 lr` and `u6lr` alike, but only on word boundaries: `UDM-Pro`
/// does not find `UDMPROSE`. Identifiers shorter than four characters are
/// skipped: they match everything and mean nothing.
pub fn matching<'a>(list: &'a [Advisory], models: &[String]) -> Vec<&'a Advisory> {
    let needles: Vec<String> = models
        .iter()
        .map(|m| normalize(m))
        .filter(|m| m.len() >= 4)
        .collect();
    if needles.is_empty() {
        return Vec::new();
    }

    let mut hits: Vec<&Advisory> = list
        .iter()
        .filter(|a| {
            let hay = a.haystack();
            needles.iter().any(|n| names(&hay, n))
        })
        .collect();

    // Actively exploited first, then by severity: the order to read them in.
    hits.sort_by(|a, b| {
        b.in_kev.cmp(&a.in_kev).then(
            b.cvss_score
                .unwrap_or(0.0)
                .total_cmp(&a.cvss_score.unwrap_or(0.0)),
        )
    });
    hits
}

/// Whether `hay` contains the normalized `needle` starting and ending on a
/// word boundary (a non-alphanumeric or either end), punctuation inside it
/// ignored.
fn names(hay: &str, needle: &str) -> bool {
    let chars: Vec<char> = hay.chars().collect();
    let want: Vec<char> = needle.chars().collect();
    let alnum = |i: usize| chars.get(i).is_some_and(|c| c.is_alphanumeric());
    (0..chars.len()).any(|start| {
        if !alnum(start) || (start > 0 && alnum(start - 1)) {
            return false;
        }
        let (mut i, mut k) = (start, 0);
        while k < want.len() && i < chars.len() {
            if !alnum(i) {
                i += 1;
                continue;
            }
            if chars[i].to_lowercase().ne(std::iter::once(want[k])) {
                return false;
            }
            i += 1;
            k += 1;
        }
        k == want.len() && !alnum(i)
    })
}

/// Lowercase alphanumerics only: model names are punctuated inconsistently on
/// both sides (`USW-Lite-8-PoE`, `usw lite 8 poe`).
fn normalize(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn advisory(id: &str, desc: &str, kev: bool, score: f64) -> Advisory {
        Advisory {
            id: id.into(),
            description: desc.into(),
            in_kev: kev,
            cvss_score: Some(score),
            ..Default::default()
        }
    }

    #[test]
    fn a_model_is_found_however_either_side_punctuates_it() {
        let list = vec![advisory(
            "CVE-2024-54750",
            "Ubiquiti U6-LR 6.6.65 was discovered to contain a hardcoded password",
            false,
            9.8,
        )];
        assert_eq!(matching(&list, &["U6-LR".into()]).len(), 1);
        assert_eq!(matching(&list, &["u6lr".into()]).len(), 1);
        assert_eq!(matching(&list, &["U6 LR".into()]).len(), 1);
    }

    #[test]
    fn a_model_you_do_not_own_does_not_match() {
        let list = vec![advisory(
            "CVE-2023-24104",
            "UniFi Dream Machine Pro v7.2.95",
            false,
            9.8,
        )];
        assert!(matching(&list, &["UDR7".into()]).is_empty());
    }

    #[test]
    fn the_product_metadata_is_searched_as_well_as_the_prose() {
        let mut a = advisory("CVE-1", "an issue", false, 5.0);
        a.affected_products = vec!["Ui Unifi dream machine pro firmware 7.2.95".into()];
        assert_eq!(matching(&[a], &["dream machine pro".into()]).len(), 1);
    }

    #[test]
    fn short_identifiers_are_refused_rather_than_matching_everything() {
        let list = vec![advisory(
            "CVE-1",
            "Ubiquiti UniFi anything at all",
            false,
            5.0,
        )];
        assert!(
            matching(&list, &["ap".into()]).is_empty(),
            "two letters match half the corpus"
        );
        assert!(matching(&list, &[String::new()]).is_empty());
    }

    #[test]
    fn a_model_is_matched_on_word_boundaries_not_as_a_substring() {
        let list = vec![advisory("CVE-1", "Ubiquiti UDMPROSE 4.0.6", true, 9.8)];
        assert!(matching(&list, &["UDM-Pro".into()]).is_empty());
        let list = vec![advisory("CVE-2", "Ubiquiti UDM-Pro, 4.0.6", true, 9.8)];
        assert_eq!(matching(&list, &["UDM Pro".into()]).len(), 1);
    }

    /// Naming the model is not a finding: only a CPE range for that exact
    /// model covering the installed firmware is, and only that one can count
    /// as exploited.
    #[test]
    fn only_an_advisory_whose_range_covers_the_firmware_applies() {
        let cpe = |product: &str, end: &str| CpeMatch {
            criteria: format!("cpe:2.3:o:ui:{product}:*:*:*:*:*:*:*:*"),
            vulnerable: true,
            version_end_excluding: Some(end.into()),
            ..Default::default()
        };
        let mut fixed = advisory("CVE-fixed", "Ubiquiti UDM Pro flaw", true, 9.8);
        fixed.cpe_matches = vec![cpe("udm_pro_firmware", "4.0.6")];
        let mut sibling = advisory("CVE-se", "Ubiquiti UDM Pro flaw", true, 9.8);
        sibling.cpe_matches = vec![cpe("udm_pro_se_firmware", "9.0")];
        let prose = advisory("CVE-prose", "Ubiquiti UDM Pro flaw", true, 9.8);

        let list = vec![fixed.clone(), sibling, prose];
        let on_fixed = for_device(&list, "UDM Pro", "4.0.6.6754");
        assert!(
            on_fixed.applies.is_empty(),
            "4.0.6 is the fix, not affected"
        );
        let ids: Vec<&str> = on_fixed.unchecked.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids.len(), 2, "model named, firmware not checked: {ids:?}");
        assert!(
            !ids.contains(&"CVE-fixed"),
            "a range it is outside is dropped"
        );

        assert_eq!(assess(&fixed, "UDM Pro", "4.0.5.6000"), Verdict::Applies);
        assert_eq!(assess(&fixed, "UDM Pro", ""), Verdict::Unchecked);
    }

    #[test]
    fn exploited_advisories_are_listed_before_merely_severe_ones() {
        let list = vec![
            advisory("CVE-low", "Ubiquiti UDR7 thing", false, 9.9),
            advisory("CVE-kev", "Ubiquiti UDR7 thing", true, 5.0),
        ];
        let got = matching(&list, &["UDR7".into()]);
        assert_eq!(
            got[0].id, "CVE-kev",
            "known exploitation outranks a higher score"
        );
    }
}
