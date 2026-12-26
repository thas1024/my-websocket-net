//! The portal page and its driver are two files that must agree.
//!
//! A duplicate `id` in the page silently wins by document order, and the loser is
//! whichever element the driver meant to reach. That is not a cosmetic bug: it
//! turns a feature into a button that throws. `getElementById` returns the first
//! match, so a `<section>` that shares an id with the `<input>` below it takes
//! the driver's `$('…').value` and hands back `undefined`.
//!
//! This is exactly what broke "Reach a target through an exit node": the page
//! carried `<section id="exit-node">` ("This browser as an exit") *and*
//! `<input id="exit-node">` (the exit to reach), `main.js` asked for the input,
//! got the section, and `.value.trim()` threw before the request was ever built.
//! Nothing in the Rust side noticed, because the page loads and renders fine.
//!
//! So the agreement is checked here rather than trusted: every id the driver
//! looks up must exist exactly once in the page.

use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo_file(relative: &str) -> Option<PathBuf> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest.join("../../").join(relative);
    path.exists().then_some(path)
}

/// Every `id="…"` in the page, in document order.
fn html_ids(html: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut rest = html;
    while let Some(at) = rest.find("id=\"") {
        rest = &rest[at + 4..];
        let Some(end) = rest.find('"') else { break };
        ids.push(rest[..end].to_string());
        rest = &rest[end..];
    }
    ids
}

/// Every `$('…')` the driver looks up.
///
/// The driver's helper is `const $ = (id) => document.getElementById(id)`, and
/// every call site passes a string literal, so this is the complete set. A call
/// that built its argument would have to be added here deliberately, which is
/// the point: a dynamic lookup is a lookup this check cannot vouch for.
fn js_lookups(js: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut rest = js;
    while let Some(at) = rest.find("$('") {
        rest = &rest[at + 3..];
        let Some(end) = rest.find("')") else { break };
        found.insert(rest[..end].to_string());
        rest = &rest[end..];
    }
    found
}

#[test]
fn the_portal_page_gives_every_id_exactly_once() {
    let Some(path) = repo_file("web/portal/index.html") else {
        // A source tree without the web assets cannot be checked; the build
        // embeds whatever it finds, so there is nothing here to be wrong about.
        return;
    };
    let html = std::fs::read_to_string(&path).expect("read the portal page");

    let mut seen = BTreeSet::new();
    let mut duplicates = Vec::new();
    for id in html_ids(&html) {
        if !seen.insert(id.clone()) {
            duplicates.push(id);
        }
    }
    assert!(
        duplicates.is_empty(),
        "web/portal/index.html repeats an id, so getElementById hands the driver the wrong \
         element: {duplicates:?}. Rename one of them — the driver's lookups are listed in \
         `js_lookups`."
    );
}

#[test]
fn every_id_the_driver_looks_up_exists_in_the_page() {
    let Some(page) = repo_file("web/portal/index.html") else {
        return;
    };
    let Some(driver) = repo_file("web/portal/main.js") else {
        return;
    };
    let html = std::fs::read_to_string(&page).expect("read the portal page");
    let js = std::fs::read_to_string(&driver).expect("read the portal driver");

    let present: BTreeSet<String> = html_ids(&html).into_iter().collect();
    let missing: Vec<String> = js_lookups(&js)
        .into_iter()
        .filter(|id| !present.contains(id))
        .collect();
    assert!(
        missing.is_empty(),
        "web/portal/main.js looks up ids the page does not carry: {missing:?}. Either the \
         element was renamed or removed, or it is built by the driver and this check needs \
         to learn that."
    );
}

/// The two checks above are only worth writing if they can fail.
///
/// This pins that: a page with a repeated id, driven by a lookup of the shadowed
/// name, reproduces the shape of the original bug and must be rejected.
#[test]
fn the_duplicate_id_check_actually_rejects_a_repeated_id() {
    let html = "<section id=\"exit-node\"><input id=\"exit-node\"></section>";
    let mut seen = BTreeSet::new();
    let duplicates: Vec<String> = html_ids(html)
        .into_iter()
        .filter(|id| !seen.insert(id.clone()))
        .collect();
    assert_eq!(duplicates, vec!["exit-node".to_string()]);
}
