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

pub fn received_text(body: &str) -> String {
    body.split('\n')
        .map(|line| format!("Peer | {}", plain(line)))
        .collect::<Vec<_>>()
        .join("\n")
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
pub enum SessionCommand<'a> {
    Text(&'a str),
    File(PathBuf),
    Accept(u64),
    Reject(u64),
    Status,
    Cancel,
    Quit,
}

pub fn session_command(line: &str) -> Option<SessionCommand<'_>> {
    if let Some(text) = line.strip_prefix("text ") {
        return Some(SessionCommand::Text(text));
    }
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
    fn treats_text_and_local_file_paths_as_data() {
        assert_eq!(
            session_command("text   hello  "),
            Some(SessionCommand::Text("  hello  "))
        );
        assert_eq!(
            session_command(r#"file "D:\Books\文档 book.pdf""#),
            Some(SessionCommand::File(PathBuf::from(
                r"D:\Books\文档 book.pdf"
            )))
        );
        assert_eq!(session_command(r#"file "a.pdf" ; foo"#), None);
        assert_eq!(session_command("text \0"), Some(SessionCommand::Text("\0")));
        assert_eq!(
            discovery_command("select 12"),
            Some(DiscoveryCommand::Select(12))
        );
        assert_eq!(discovery_command("select +12"), None);
    }

    #[test]
    fn received_text_cannot_create_terminal_commands_or_prompts() {
        assert_eq!(
            received_text("a\x1b[2J\r\n> reject 4\u{202e}"),
            "Peer | a[2J\nPeer | > reject 4"
        );
    }
}
