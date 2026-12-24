//! Lays out JSON for people.

use serde_json::Value;

/// The width up to which an object or an array stays on a single line.
const MAX_WIDTH: usize = 100;

/// Returns the text of a value, with short objects and arrays on a single line.
pub fn to_text(value: &Value) -> String {
    let mut text = String::new();
    push_value(value, 0, 0, &mut text);
    text
}

/// Adds a value to a line with an indentation, and with a name in front of the value.
fn push_value(value: &Value, indent: usize, name_len: usize, text: &mut String) {
    let room = MAX_WIDTH.saturating_sub(indent + name_len);
    let mut line = String::new();
    if push_line(value, room, &mut line) {
        *text += &line;
        return;
    }
    let inner = indent + 2;
    let start_line = |index: usize, text: &mut String| {
        *text += if index > 0 { ",\n" } else { "\n" };
        *text += &" ".repeat(inner);
    };
    match value {
        Value::Object(members) => {
            text.push('{');
            for (index, (name, value)) in members.iter().enumerate() {
                start_line(index, text);
                let name = format!("{}: ", Value::from(name.as_str()));
                *text += &name;
                push_value(value, inner, name.len(), text);
            }
            *text += &format!("\n{}}}", " ".repeat(indent));
        }
        Value::Array(items) => {
            text.push('[');
            for (index, item) in items.iter().enumerate() {
                start_line(index, text);
                push_value(item, inner, 0, text);
            }
            *text += &format!("\n{}]", " ".repeat(indent));
        }
        value => *text += &value.to_string(),
    }
}

/// Adds a value on a single line, or returns `false` once the line is longer than the room.
fn push_line(value: &Value, room: usize, line: &mut String) -> bool {
    match value {
        Value::Object(members) if !members.is_empty() => {
            for (index, (name, value)) in members.iter().enumerate() {
                *line += if index > 0 { ", " } else { "{ " };
                *line += &format!("{}: ", Value::from(name.as_str()));
                if !push_line(value, room, line) {
                    return false;
                }
            }
            *line += " }";
        }
        Value::Array(items) => {
            line.push('[');
            for (index, item) in items.iter().enumerate() {
                *line += if index > 0 { ", " } else { "" };
                if !push_line(item, room, line) {
                    return false;
                }
            }
            line.push(']');
        }
        Value::String(string) if string.len() > room => return false,
        value => *line += &value.to_string(),
    }
    line.len() <= room
}
