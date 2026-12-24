//! The interface between the page and the library.

use std::cell::OnceCell;

use pgp_dump::{
    Kind, Node, Outline, Secrets, SessionKey, TextOptions, Value, split_blocks, write_block,
    write_json,
};
use serde::Serialize;
use wasm_bindgen::prelude::*;

use crate::{
    path::{json_path, tree_path},
    sections::Sections,
};

/// Longer values are cut off until the page asks for them.
const MAX_VALUE_LEN: usize = 200;

const TEXT_WIDTH: usize = 120;

/// An entry of the outline, as the page sees it.
#[derive(Serialize)]
struct Row<'a> {
    kind: &'static str,
    label: &'a str,
    value: String,
    aside: &'a str,
    depth: usize,
    /// The index of the first row after this one and its descendants.
    next: usize,
    open: bool,
    buffer: usize,
    start: usize,
    end: usize,
}

#[wasm_bindgen]
pub struct Dump {
    input: Vec<u8>,
    secrets: Secrets,
    roots: Vec<Node>,
    json: OnceCell<String>,
}

#[wasm_bindgen]
impl Dump {
    /// Dissects data. The session key and the password may be empty.
    #[wasm_bindgen(constructor)]
    pub fn new(input: Vec<u8>, session_key: &str, password: &str) -> Result<Dump, JsError> {
        let session_key = match session_key.trim() {
            "" => None,
            key => Some(key.parse::<SessionKey>()?),
        };
        let secrets = Secrets {
            session_key,
            password: (!password.is_empty()).then(|| password.into()),
        };
        let blocks = split_blocks(&input).into_iter();
        let roots = blocks.map(|block| block.into_node(&secrets));
        let roots = roots.collect();
        Ok(Self {
            input,
            secrets,
            roots,
            json: OnceCell::new(),
        })
    }

    /// Returns the rows of the tree as JSON.
    pub fn rows(&self) -> Result<String, JsError> {
        let outline = Outline::new(&self.roots);
        let rows = outline.entries.iter().map(|entry| Row {
            kind: match (entry.node.kind, &entry.node.value) {
                (Kind::Block, _) => "block",
                (Kind::Packet, _) => "packet",
                (Kind::Warning, _) => "warning",
                (_, Value::Quote(_) | Value::OwnedQuote(_)) => "quote",
                (_, Value::Mpi { .. }) => "mpi",
                (Kind::MpiPart, Value::Hex(_)) => "mpi-digits",
                (_, Value::Hex(_)) => "hex",
                (Kind::Derived, _) => "derived",
                (Kind::Field | Kind::MpiPart, _) => "field",
            },
            label: entry.node.label,
            value: outline.value(entry, MAX_VALUE_LEN),
            aside: &entry.node.aside,
            depth: entry.depth,
            next: entry.end,
            open: Outline::is_expanded_at_first(entry),
            buffer: entry.buffer,
            start: entry.span.start,
            end: entry.span.end,
        });
        let json = serde_json::to_string(&rows.collect::<Vec<_>>())?;
        Ok(json)
    }

    /// Returns the value of a row, cut off at roughly `limit` characters.
    pub fn value(&self, row: usize, limit: usize) -> String {
        let outline = Outline::new(&self.roots);
        let entry = outline.entries.get(row);
        let value = entry.map(|entry| outline.value(entry, limit));
        value.unwrap_or_default()
    }

    /// Returns the bytes that rows refer to by the index of their buffer.
    pub fn buffer(&self, index: usize) -> Vec<u8> {
        let outline = Outline::new(&self.roots);
        let bytes = outline.buffers.get(index).copied();
        bytes.unwrap_or_default().to_vec()
    }

    /// Returns what the command line tool prints, with the parts of MPIs or without.
    pub fn text(&self, mpis: bool) -> Result<String, JsError> {
        let options = TextOptions {
            hex: false,
            full: false,
            mpis,
            offsets: false,
            color: false,
            width: TEXT_WIDTH,
            secrets: &self.secrets,
        };
        let mut out = Vec::new();
        for (index, block) in split_blocks(&self.input).iter().enumerate() {
            if index > 0 {
                out.push(b'\n');
            }
            write_block(&mut out, block, &options)?;
        }
        Ok(String::from_utf8(out)?)
    }

    /// Returns what the command line tool prints with `--json`.
    pub fn json(&self) -> Result<String, JsError> {
        if let Some(json) = self.json.get() {
            return Ok(json.clone());
        }
        let mut out = Vec::new();
        for block in split_blocks(&self.input) {
            write_json(&mut out, &block, &self.secrets, false)?;
        }
        let json = String::from_utf8(out)?;
        Ok(self.json.get_or_init(|| json).clone())
    }

    /// Returns the sections of the standards about a row of the tree, as JSON.
    #[wasm_bindgen(js_name = sectionsOfRow)]
    pub fn sections_of_row(&self, row: usize) -> Result<String, JsError> {
        let path = tree_path(&Outline::new(&self.roots), row);
        let json = serde_json::to_string(&Sections::find(&path))?;
        Ok(json)
    }

    /// Returns the sections of the standards about a line of the JSON, as JSON.
    #[wasm_bindgen(js_name = sectionsOfLine)]
    pub fn sections_of_line(&self, line: usize) -> Result<String, JsError> {
        let path = json_path(&self.json()?, line);
        let json = serde_json::to_string(&Sections::find(&path))?;
        Ok(json)
    }
}
