use crate::args::decimal;
use std::path::PathBuf;

pub fn plain(value: &str) -> String {
    value
        .chars()
        .filter(|ch| {
            !ch.is_control()
                && !matches!(ch, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect()
}

#[derive(Debug, Eq, PartialEq)]
pub enum DiscoveryCommand {
    List,
    Select(u64),
    Accept(u64),
    Reject(u64),
    Back,
    Quit,
}

pub fn discovery_command(line: &str) -> Option<DiscoveryCommand> {
    match command_words(line)? {
        ("list", None) => Some(DiscoveryCommand::List),
        ("select", Some(id)) => decimal(id).map(DiscoveryCommand::Select),
        ("accept", Some(id)) => decimal(id).map(DiscoveryCommand::Accept),
        ("reject", Some(id)) => decimal(id).map(DiscoveryCommand::Reject),
        ("back", None) => Some(DiscoveryCommand::Back),
        ("quit", None) => Some(DiscoveryCommand::Quit),
        _ => None,
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum SessionCommand {
    File(PathBuf),
    Accept(u64),
    Reject(u64),
    Status,
    Cancel,
    Quit,
}

pub fn session_command(line: &str) -> Option<SessionCommand> {
    if let Some(path) = line.strip_prefix("file ") {
        let path = path.trim();
        let quoted = path.strip_prefix('"').and_then(|p| p.strip_suffix('"'))?;
        return (!quoted.is_empty()
            && !quoted.contains('"')
            && !quoted.chars().any(char::is_control))
        .then(|| SessionCommand::File(PathBuf::from(quoted)));
    }
    match command_words(line)? {
        ("accept", Some(id)) => decimal(id).map(SessionCommand::Accept),
        ("reject", Some(id)) => decimal(id).map(SessionCommand::Reject),
        ("status", None) => Some(SessionCommand::Status),
        ("cancel", None) => Some(SessionCommand::Cancel),
        ("quit", None) => Some(SessionCommand::Quit),
        _ => None,
    }
}

fn command_words(line: &str) -> Option<(&str, Option<&str>)> {
    let mut words = line.split_whitespace();
    let command = (words.next()?, words.next());
    words.next().is_none().then_some(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn treats_local_file_paths_as_data() {
        assert_eq!(
            session_command(r#"file "D:\Books\文档 book.pdf""#),
            Some(SessionCommand::File(PathBuf::from(
                r"D:\Books\文档 book.pdf"
            )))
        );
        assert_eq!(session_command(r#"file "a.pdf" ; foo"#), None);
        assert_eq!(session_command("text hello"), None);
        assert_eq!(
            discovery_command("select 12"),
            Some(DiscoveryCommand::Select(12))
        );
        assert_eq!(discovery_command("select +12"), None);
    }
}
