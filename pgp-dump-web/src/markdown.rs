//! Shows the specification of the JSON format, which is a Markdown file.

use pulldown_cmark::{Options, Parser, html};
use wasm_bindgen::prelude::*;

/// Converts Markdown with tables to HTML.
#[wasm_bindgen(js_name = markdownToHtml)]
pub fn markdown_to_html(markdown: &str) -> String {
    let mut out = String::new();
    html::push_html(&mut out, Parser::new_ext(markdown, Options::ENABLE_TABLES));
    out
}
