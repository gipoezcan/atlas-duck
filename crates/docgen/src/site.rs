//! The whole output of one set: pages, manifests, search indexes, copied assets.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::fs;
use std::path::Path;

use crate::frontmatter::{self, FrontMatter, Mode};
use crate::render::{self, Ctx, Rendered, Set, escape, page_href};
use crate::search::{self, Entry, json_str};

/// Output path (relative to the set's output directory, `/`-separated) -> bytes.
pub type Files = BTreeMap<String, Vec<u8>>;

pub const LANGS: [&str; 2] = ["en", "de"];

pub struct SourcePage {
    pub fm: FrontMatter,
    pub body: String,
}

pub struct Sources {
    /// language -> pages sorted by id
    pub langs: BTreeMap<String, Vec<SourcePage>>,
    pub css: String,
    pub js: String,
}

fn read(path: &Path) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text.replace("\r\n", "\n"))
}

/// Reads `<src>/{en,de}/*.md` and `<src>/assets/{help.css,help.js}`.
pub fn load(src: &Path) -> Result<Sources, String> {
    let mut langs = BTreeMap::new();
    for lang in LANGS {
        let dir = src.join(lang);
        let mut files: Vec<_> = fs::read_dir(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .map(|entry| {
                entry
                    .map(|e| e.path())
                    .map_err(|e| format!("{}: {e}", dir.display()))
            })
            .collect::<Result<_, _>>()?;
        files.sort();
        let mut pages: Vec<SourcePage> = Vec::new();
        for path in files
            .into_iter()
            .filter(|p| p.extension().is_some_and(|x| x == "md"))
        {
            let text = read(&path)?;
            let (fm, body) =
                frontmatter::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if fm.id != stem {
                return Err(format!(
                    "{}: front matter id `{}` is not the file stem",
                    path.display(),
                    fm.id
                ));
            }
            pages.push(SourcePage {
                fm,
                body: body.to_string(),
            });
        }
        langs.insert(lang.to_string(), pages);
    }
    Ok(Sources {
        langs,
        css: read(&src.join("assets/help.css"))?,
        js: read(&src.join("assets/help.js"))?,
    })
}

struct Text {
    search: &'static str,
    no_results: &'static str,
    contents: &'static str,
    skip: &'static str,
    /// The product name and the guide's name (the part after the product name is muted).
    product: &'static str,
    guide: &'static str,
    /// The name of the other language, in that language.
    other: &'static str,
    /// The server set's link back to the app (its start page, `/approvals`).
    open_app: &'static str,
    /// The server set's 404 page (`404.html`).
    not_found_title: &'static str,
    not_found_text: &'static str,
    not_found_index: &'static str,
}

fn text(lang: &str) -> Text {
    if lang == "de" {
        Text {
            search: "Hilfe durchsuchen",
            no_results: "Keine Treffer",
            contents: "Inhalt",
            skip: "Zum Inhalt springen",
            product: "atlas-duck",
            guide: "Benutzerhandbuch",
            other: "English",
            open_app: "atlas-duck öffnen",
            not_found_title: "Seite nicht gefunden",
            not_found_text: "Diese Seite gibt es im Benutzerhandbuch nicht. Vielleicht ist der Link veraltet oder die Adresse enthält einen Tippfehler.",
            not_found_index: "Zur Übersicht des Benutzerhandbuchs",
        }
    } else {
        Text {
            search: "Search help",
            no_results: "No results",
            contents: "Contents",
            skip: "Skip to the content",
            product: "atlas-duck",
            guide: "User guide",
            other: "Deutsch",
            open_app: "Open atlas-duck",
            not_found_title: "Page not found",
            not_found_text: "This page does not exist in the user guide. The link may be out of date, or the address may contain a typo.",
            not_found_index: "Go to the user guide overview",
        }
    }
}

/// The app's start page; the server set's header links back to it.
pub const APP_HREF: &str = "/approvals";

/// The product mark of the app header (`app/ui/src/shared/BrandMark.tsx`, same paths; the test
/// `brand_mark_matches_the_app` keeps the two equal). Decorative: the name beside it is the text.
pub const BRAND_MARK: &str = "<svg aria-hidden=\"true\" focusable=\"false\" width=\"28\" height=\"28\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z\"/><path d=\"M9 12l2 2 4-4\"/></svg>";

fn other_lang(lang: &str) -> &'static str {
    if lang == "de" { "en" } else { "de" }
}

fn in_set(mode: Mode, set: Set) -> bool {
    matches!(
        (mode, set),
        (Mode::Both, _) | (Mode::Desktop, Set::Desktop) | (Mode::Server, Set::Server)
    )
}

struct Built<'a> {
    src: &'a SourcePage,
    rendered: Rendered,
}

/// What differs between a guide page and the 404 page around the shared chrome.
struct Chrome<'a> {
    /// The page's own title (the tab title is `atlas-duck: <title> – <guide>`, the scheme of the
    /// app's `atlas-duck: <page>`).
    title: &'a str,
    /// Prefix of the `assets/` files: empty for a page (relative), `/docs/<lang>/` for the 404
    /// page, which is served at any depth below `/docs/`.
    assets: &'a str,
    /// The other language's version of this page.
    switch: String,
    /// The current page id (marked and expanded in the contents), `None` on the 404 page.
    current: Option<&'a str>,
}

fn chrome_html(set: Set, lang: &str, all: &[Built], c: &Chrome, main: &str) -> String {
    let t = text(lang);
    let other = other_lang(lang);
    let title = escape(c.title);
    let assets = c.assets;
    let mut h = String::new();
    let _ = write!(
        h,
        "<!doctype html>\n<html lang=\"{lang}\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{product}: {title} – {guide}</title>\n{icon}\
         <link rel=\"stylesheet\" href=\"{assets}assets/help.css\">\n\
         <script src=\"{assets}assets/search-index.js\" defer></script>\n\
         <script src=\"{assets}assets/help.js\" defer></script>\n</head>\n<body>\n\
         <a class=\"skip-link\" href=\"#content\">{skip}</a>\n",
        product = t.product,
        guide = t.guide,
        skip = t.skip,
        // The server serves the tab icon at `/favicon.svg`; the desktop help has none.
        icon = if set == Set::Server {
            "<link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\">\n"
        } else {
            ""
        },
    );
    let _ = write!(
        h,
        "<header class=\"bar\">\n<a class=\"brand\" href=\"{index}\">{BRAND_MARK}{product} <span class=\"brand-sub\">{guide}</span></a>\n\
         <div class=\"search\" role=\"search\" hidden>\n<label class=\"visually-hidden\" for=\"help-search\">{search}</label>\n\
         <input id=\"help-search\" type=\"search\" placeholder=\"{search}\" autocomplete=\"off\" data-empty=\"{empty}\">\n\
         <ul id=\"help-results\" hidden></ul>\n</div>\n\
         <div class=\"bar-tools\">\n<a class=\"lang-switch\" lang=\"{other}\" hreflang=\"{other}\" href=\"{switch}\">{other_name}</a>\n",
        index = page_href(set, lang, "index", None),
        product = t.product,
        guide = t.guide,
        search = t.search,
        empty = t.no_results,
        switch = c.switch,
        other_name = t.other,
    );
    if set == Set::Server {
        let _ = writeln!(
            h,
            "<a class=\"app-link\" href=\"{APP_HREF}\">{}</a>",
            t.open_app
        );
    }
    h.push_str("</div>\n</header>\n");
    // The contents fold behind a "Contents" button on a narrow screen (help.css, help.js); on a
    // wide one they are always shown.
    let _ = writeln!(
        h,
        "<div class=\"layout\">\n<nav class=\"toc\" aria-label=\"{0}\">\n<details>\n<summary>{0}</summary>\n<ul>",
        t.contents
    );
    for b in all {
        let current_page = c.current == Some(b.src.fm.id.as_str());
        let _ = write!(
            h,
            "<li><a href=\"{}\"{}>{}</a>",
            page_href(set, lang, &b.src.fm.id, None),
            if current_page {
                " aria-current=\"page\""
            } else {
                ""
            },
            escape(&b.src.fm.title),
        );
        if current_page {
            h.push_str("\n<ul>\n");
            for sub in b.rendered.headings.iter().filter(|s| s.level == 2) {
                let _ = writeln!(
                    h,
                    "<li><a href=\"#{}\">{}</a></li>",
                    sub.id,
                    escape(&sub.text)
                );
            }
            h.push_str("</ul>\n");
        }
        h.push_str("</li>\n");
    }
    let _ = write!(
        h,
        "</ul>\n</details>\n</nav>\n<main id=\"content\" tabindex=\"-1\">\n<h1>{title}</h1>\n{main}</main>\n</div>\n</body>\n</html>\n",
    );
    h
}

fn page_html(set: Set, lang: &str, all: &[Built], current: &Built) -> String {
    let other = other_lang(lang);
    let id = &current.src.fm.id;
    let chrome = Chrome {
        title: &current.src.fm.title,
        assets: "",
        switch: match set {
            Set::Desktop => format!("../{other}/{id}.html"),
            Set::Server => page_href(set, other, id, None),
        },
        current: Some(id),
    };
    chrome_html(set, lang, all, &chrome, &current.rendered.html)
}

/// The server set's `404.html`: what `/docs/<lang>/<unknown>` answers (crates/server
/// `static_files::docs_not_found`), with links to the guide's index and to the app.
fn not_found_html(lang: &str, all: &[Built]) -> String {
    let t = text(lang);
    let set = Set::Server;
    let chrome = Chrome {
        title: t.not_found_title,
        assets: &format!("/docs/{lang}/"),
        switch: page_href(set, other_lang(lang), "index", None),
        current: None,
    };
    let main = format!(
        "<p>{}</p>\n<ul>\n<li><a href=\"{}\">{}</a></li>\n<li><a href=\"{APP_HREF}\">{}</a></li>\n</ul>\n",
        escape(t.not_found_text),
        page_href(set, lang, "index", None),
        escape(t.not_found_index),
        escape(t.open_app),
    );
    chrome_html(set, lang, all, &chrome, &main)
}

fn manifest(set: Set, lang: &str, all: &[Built]) -> String {
    let mut out = format!(
        "{{\n  \"lang\": {},\n  \"set\": {},\n  \"pages\": [\n",
        json_str(lang),
        json_str(if set == Set::Desktop {
            "desktop"
        } else {
            "server"
        })
    );
    for (i, b) in all.iter().enumerate() {
        let anchors: Vec<String> = b
            .rendered
            .headings
            .iter()
            .map(|h| json_str(&h.id))
            .collect();
        let _ = write!(
            out,
            "    {{\"id\": {}, \"title\": {}, \"file\": {}, \"anchors\": [{}]}}",
            json_str(&b.src.fm.id),
            json_str(&b.src.fm.title),
            json_str(&format!("{}.html", b.src.fm.id)),
            anchors.join(", "),
        );
        out.push_str(if i + 1 < all.len() { ",\n" } else { "\n" });
    }
    out.push_str("  ]\n}\n");
    out
}

fn entries(set: Set, lang: &str, all: &[Built]) -> Vec<Entry> {
    let mut out = Vec::new();
    for b in all {
        let id = &b.src.fm.id;
        for s in &b.rendered.sections {
            let lead = s.anchor.is_empty();
            out.push(Entry {
                page: id.clone(),
                anchor: s.anchor.clone(),
                title: b.src.fm.title.clone(),
                heading: if lead {
                    b.src.fm.title.clone()
                } else {
                    s.heading.clone()
                },
                text: search::snippet(&s.text),
                href: page_href(set, lang, id, (!lead).then_some(s.anchor.as_str())),
            });
        }
    }
    out
}

/// The files of `set`: for each language `<lang>/<page>.html`, `manifest.json`, `assets/help.css`,
/// `assets/help.js` and `assets/search-index.js`, and for the server set `404.html`. Fails on a
/// dangling internal link, a page that exists in one language only, or a set without an `index`
/// page.
pub fn generate(sources: &Sources, set: Set) -> Result<Files, String> {
    let mut files = Files::new();
    let mut ids_by_lang: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

    for (lang, pages) in &sources.langs {
        let mut chosen: Vec<&SourcePage> =
            pages.iter().filter(|p| in_set(p.fm.mode, set)).collect();
        chosen.sort_by(|a, b| (a.fm.order, &a.fm.id).cmp(&(b.fm.order, &b.fm.id)));
        if !chosen.iter().any(|p| p.fm.id == "index") {
            return Err(format!("{lang}: the set has no `index` page"));
        }
        ids_by_lang.insert(lang, chosen.iter().map(|p| p.fm.id.as_str()).collect());

        let mut built = Vec::new();
        for src in chosen {
            let id = &src.fm.id;
            let ctx = Ctx {
                set,
                lang,
                page: id,
            };
            let body = render::strip_modes(&src.body, src.fm.mode, set)
                .map_err(|e| format!("{lang}/{id}: {e}"))?;
            let rendered =
                render::render_body(&body, &ctx).map_err(|e| format!("{lang}/{id}: {e}"))?;
            built.push(Built { src, rendered });
        }

        let anchors: BTreeMap<&str, BTreeSet<&str>> = built
            .iter()
            .map(|b| {
                (
                    b.src.fm.id.as_str(),
                    b.rendered.headings.iter().map(|h| h.id.as_str()).collect(),
                )
            })
            .collect();
        for b in &built {
            for link in &b.rendered.links {
                let Some(target) = anchors.get(link.page.as_str()) else {
                    return Err(format!(
                        "{lang}/{}: links to page `{}`, which is not in the {set:?} set",
                        b.src.fm.id, link.page
                    ));
                };
                if let Some(a) = &link.anchor
                    && !target.contains(a.as_str())
                {
                    return Err(format!(
                        "{lang}/{}: links to `{}#{a}`, which does not exist",
                        b.src.fm.id, link.page
                    ));
                }
            }
        }

        for b in &built {
            files.insert(
                format!("{lang}/{}.html", b.src.fm.id),
                page_html(set, lang, &built, b).into_bytes(),
            );
        }
        if set == Set::Server {
            files.insert(
                format!("{lang}/404.html"),
                not_found_html(lang, &built).into_bytes(),
            );
        }
        files.insert(
            format!("{lang}/manifest.json"),
            manifest(set, lang, &built).into_bytes(),
        );
        files.insert(
            format!("{lang}/assets/help.css"),
            sources.css.clone().into_bytes(),
        );
        files.insert(
            format!("{lang}/assets/help.js"),
            sources.js.clone().into_bytes(),
        );
        files.insert(
            format!("{lang}/assets/search-index.js"),
            search::index_js(&entries(set, lang, &built)).into_bytes(),
        );
    }

    let mut sets = ids_by_lang.values();
    if let Some(first) = sets.next()
        && sets.any(|s| s != first)
    {
        return Err(format!(
            "the languages have different pages in the {set:?} set: {ids_by_lang:?}"
        ));
    }
    Ok(files)
}
