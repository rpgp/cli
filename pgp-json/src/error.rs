//! Why octets or JSON cannot be converted.

use derive_more::{Display, Error};

pub type Result<T = ()> = std::result::Result<T, Error>;

/// The reason why octets have no members, or why JSON has no octets.
#[derive(Clone, Debug, Display, Error, PartialEq)]
pub enum Error {
    #[display("the data is cut off")]
    CutOff,
    #[display("there are octets after the last field")]
    Leftover,
    #[display("the members give other octets")]
    Inexact,
    #[display("the nesting is too deep")]
    TooDeep,
    #[display("a text is not valid UTF-8")]
    InvalidUtf8,
    #[display("a text has a character that JSON or databases do not accept")]
    InvalidCharacter,
    #[display("this type has no members")]
    NoMembers,
    #[display("{_0}")]
    Unsupported(#[error(not(source))] &'static str),

    #[display("the format version is not 1")]
    FormatVersion,
    #[display("`{_0}` is missing")]
    Missing(#[error(not(source))] &'static str),
    #[display("`{_0}` is not a member here")]
    UnknownMember(#[error(not(source))] String),
    #[display("`{_0}` has the wrong type or size, or is out of range")]
    InvalidValue(#[error(not(source))] &'static str),
    #[display("some members are left out")]
    Omitted,
    #[display("only the last packet can have an indeterminate length or raw octets")]
    NotLast,
    #[display("in {place}: {err}")]
    In { place: String, err: Box<Error> },
}

impl Error {
    /// Adds where in the document the error is.
    pub(crate) fn within(self, place: impl Into<String>) -> Self {
        let place = place.into();
        match self {
            Self::In { place: inner, err } => Self::In {
                place: format!("{place}.{inner}"),
                err,
            },
            err => Self::In {
                place,
                err: Box::new(err),
            },
        }
    }
}
