//! A tree laid out as a list, for interfaces that expand and collapse nodes.

use std::ops::Range;

use crate::node::{Kind, Node};

#[derive(Debug)]
pub struct Entry<'a> {
    pub node: &'a Node,
    pub depth: usize,
    /// The index of the buffer that the values of the node refer to.
    pub value_buffer: usize,
    /// The index of the buffer to show next to the node.
    pub buffer: usize,
    /// The bytes to highlight in that buffer.
    pub span: Range<usize>,
    /// The index of the first entry after this one and its descendants.
    pub end: usize,
}

/// The nodes of a tree in the order they are shown, and the buffers they refer to.
#[derive(Debug, Default)]
pub struct Outline<'a> {
    pub entries: Vec<Entry<'a>>,
    pub buffers: Vec<&'a [u8]>,
}

impl<'a> Outline<'a> {
    pub fn new(roots: &'a [Node]) -> Self {
        let mut outline = Self::default();
        for root in roots {
            outline.add(root, 0, 0);
        }
        outline
    }

    fn add(&mut self, node: &'a Node, depth: usize, value_buffer: usize) {
        let index = self.entries.len();
        let own_buffer = node.buffer.as_deref().map(|bytes| {
            self.buffers.push(bytes);
            self.buffers.len() - 1
        });
        let (buffer, span) = match (&node.buffer, own_buffer) {
            (Some(bytes), Some(own)) if node.span.is_empty() => (own, 0..bytes.len()),
            _ => (value_buffer, node.span.clone()),
        };
        self.entries.push(Entry {
            node,
            depth,
            value_buffer,
            buffer,
            span,
            end: index + 1,
        });
        for child in &node.children {
            self.add(child, depth + 1, own_buffer.unwrap_or(value_buffer));
        }
        let end = self.entries.len();
        if let Some(entry) = self.entries.get_mut(index) {
            entry.end = end;
        }
    }

    /// Returns the value of an entry as a single line.
    pub fn value(&self, entry: &Entry<'_>, limit: usize) -> String {
        let buffer = self.buffers.get(entry.value_buffer).copied();
        entry.node.value.render(buffer.unwrap_or_default(), limit)
    }

    /// Returns the ancestors of an entry, the outermost first.
    pub fn ancestors(&self, index: usize) -> impl Iterator<Item = usize> {
        self.entries
            .iter()
            .enumerate()
            .take(index)
            .filter(move |(_, entry)| entry.end > index)
            .map(|(ancestor, _)| ancestor)
    }

    /// Returns whether an entry should start out expanded.
    pub fn is_expanded_at_first(entry: &Entry<'_>) -> bool {
        entry.node.kind == Kind::Block || entry.node.buffer.is_some() && entry.node.span.is_empty()
    }
}
