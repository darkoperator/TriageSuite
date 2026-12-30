//! Command lines and paths as they compare, and text as it is safe to show.

/// The longest summary, in characters.
pub(crate) const SUMMARY: usize = 200;

/// `text` as one line of at most `max` characters. Control characters, and
/// those that hide text or change its order, are written as escapes.
pub(crate) fn one_line(text: &str, max: usize) -> String {
    let mut line = String::new();
    let mut length = 0;
    // Where to cut, should there be no room for "..." after what follows.
    let mut cut = 0;
    for c in text.trim().chars() {
        let shown = match c {
            '\n' | '\r' | '\t' => c.escape_default().to_string(),
            _ if is_unsafe(c) => c.escape_unicode().to_string(),
            _ => c.to_string(),
        };
        let size = shown.chars().count();
        if length + size > max {
            line.truncate(cut);
            line.push_str("...");
            return line;
        }
        line.push_str(&shown);
        length += size;
        if length + 3 <= max {
            cut = line.len();
        }
    }
    line
}

/// Whether a terminal acts on it, or it changes how others are shown.
pub(crate) fn is_unsafe(c: char) -> bool {
    c.is_control() || is_format(c)
}

/// Characters with no shape of their own, and letters that are drawn as
/// nothing.
fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// A name from the evidence, set off from the words around it.
pub(super) fn quoted(name: &str) -> String {
    format!("\"{}\"", one_line(name, 60).replace('"', "\\\""))
}

pub(crate) fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

pub(crate) fn is_named(path: &str, name: &str) -> bool {
    file_name(path).eq_ignore_ascii_case(name)
}

/// Without the blanks around it that Windows takes for some. One of Unicode, as
/// `U+00A0`, is a part of a name like any letter.
pub(super) fn trimmed(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_ascii_whitespace())
}

/// The program and the arguments of a command line. A path with spaces and no
/// quotes ends at its first `.exe`, unless an argument begins before that.
pub(super) fn split_command(command: &str) -> (&str, &str) {
    let command = trimmed(command);
    if let Some(found) = quoted_program(command) {
        return found;
    }
    let command = command.trim_start_matches('"');
    let mut ends = word_ends(command);
    let first = ends.next().unwrap_or(0);
    let split = |end: usize| (&command[..end], command[end..].trim());
    let is_program = |end: usize| ends_with_exe(&command[..end]);
    // A bare name is looked for in the path, and has no spaces.
    if is_program(first) || !command[..first].contains(['\\', '/']) {
        return split(first);
    }
    let mut from = first;
    for end in ends {
        let word = command[from..end].trim_start();
        let is_argument = word.starts_with(['/', '"'])
            || word.starts_with(r"\\")
            || word.contains(':')
            || word.len() > 1 && word.starts_with('-');
        if is_argument {
            break;
        }
        if is_program(end) {
            return split(end);
        }
        from = end;
    }
    split(first)
}

fn quoted_program(command: &str) -> Option<(&str, &str)> {
    let (program, arguments) = command.strip_prefix('"')?.split_once('"')?;
    Some((program, arguments.trim()))
}

/// Where each word of `text` ends.
fn word_ends(text: &str) -> impl Iterator<Item = usize> + '_ {
    let is_blank = |c: char| c.is_ascii_whitespace();
    let blank = move |at: usize| text[at..].chars().next().is_none_or(is_blank);
    let ends = text.char_indices().filter(move |&(_, c)| !is_blank(c));
    let ends = ends.map(|(at, c)| at + c.len_utf8());
    ends.filter(move |&end| blank(end))
}

fn ends_with_exe(path: &str) -> bool {
    let start = path.len().checked_sub(4);
    let end = start.and_then(|start| path.get(start..));
    end.is_some_and(|end| end.eq_ignore_ascii_case(".exe"))
}

/// What follows the program `image` in its command line. `None` when it does
/// not begin with that program, as a command line can begin with any text.
pub(crate) fn arguments<'a>(command: &'a str, image: &str) -> Option<&'a str> {
    let command = command.trim();
    let name = file_name(image);
    let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
    let is_image = |program| {
        let program = file_name(program);
        program.eq_ignore_ascii_case(name) || program.eq_ignore_ascii_case(stem)
    };
    if let Some((program, arguments)) = quoted_program(command) {
        return is_image(program).then_some(arguments);
    }
    let first = word_ends(command).next()?;
    if is_image(&command[..first]) {
        return Some(command[first..].trim());
    }
    // The whole path, when it has spaces.
    let end = word_ends(command).nth(image.split_ascii_whitespace().count().checked_sub(1)?)?;
    same_path(&command[..end], image).then(|| command[end..].trim())
}

/// Whether a command line names the program `image`, in whatever form it is
/// written: PowerShell gives `pwsh.exe` as `pwsh.dll`, and no quotes.
pub(super) fn names_program(line: &str, image: &str) -> bool {
    let name = file_name(image).to_lowercase();
    let stem = name.rsplit_once('.').map_or(&*name, |(stem, _)| stem);
    let ends = |c: char| matches!(c, '\\' | '/' | '"' | '\'') || c.is_whitespace();
    let line = line.to_lowercase();
    !stem.is_empty()
        && line.match_indices(stem).any(|(at, _)| {
            let after = &line[at + stem.len()..];
            let after = after.chars().next();
            line[..at].chars().next_back().is_none_or(ends)
                && after.is_none_or(|c| ends(c) || c == '.')
        })
}

/// Lower case, with the prefixes and variables that every program has written
/// one way.
fn normal(text: &str) -> String {
    let text = trimmed(text).to_lowercase();
    let (quote, text) = match text.strip_prefix('"') {
        Some(rest) => ("\"", rest),
        None => ("", &*text),
    };
    let text = [r"\??\", r"\\?\", r"\\.\"]
        .iter()
        .find_map(|prefix| text.strip_prefix(prefix))
        .unwrap_or(text);
    let text = match text.strip_prefix(r"\systemroot\") {
        Some(rest) => format!(r"{quote}%windir%\{rest}"),
        None if text.starts_with(r"system32\") => format!(r"{quote}%windir%\{text}"),
        None => format!("{quote}{text}"),
    };
    text.replace("%comspec%", r"%windir%\system32\cmd.exe")
        .replace("%systemroot%", "%windir%")
        // A service's, when it runs as SYSTEM.
        .replace("%temp%", r"%windir%\temp")
        .replace("%tmp%", r"%windir%\temp")
}

/// A path as Windows opens it: one kind of separator, and no `.` or `..`. In a
/// command the name can end in blanks or dots that count for nothing; when it is
/// `exact`, that is another file. A folder that ends so always is another one:
/// `C:\Windows \System32` is not in `C:\Windows`.
fn resolved(path: &str, exact: bool) -> String {
    let path = path.replace('/', r"\");
    let last = path.trim_end_matches('\\').split('\\').count() - 1;
    let share = if path.starts_with(r"\\") { r"\\" } else { "" };
    let mut parts: Vec<&str> = Vec::new();
    for (at, part) in path.split('\\').enumerate() {
        let part = match part {
            ".." => part,
            _ if at == last && !exact => part.trim_end_matches(['.', ' ']),
            _ => part,
        };
        match part {
            ".." => {
                // The drive stays.
                if parts.len() > 1 {
                    parts.pop();
                }
            }
            "" | "." => {}
            _ => parts.push(part),
        }
    }
    format!("{share}{}", parts.join(r"\"))
}

/// Whether a path is that of no program that its folders are known for: one of
/// them ends in a blank or a dot, which only a path that Windows takes as it is
/// can have, or it is a stream of a file, `c:\windows\a.exe:b.exe`. When it is
/// `exact`, its name must not end so, either, nor have a blank of Unicode.
fn is_literal(path: &str, exact: bool) -> bool {
    let ends = |c: char| c.is_whitespace() || c == '.';
    let odd = |part: &str| part.ends_with(ends) && ![".", ".."].contains(&part);
    let is_it = |path: &str| {
        let mut parts = path.rsplit(['\\', '/']);
        let name = parts.next().unwrap_or("");
        name.contains(':')
            || exact && (odd(name) || name.contains(|c: char| c.is_whitespace() && !c.is_ascii()))
            || parts.any(|part| odd(part) || part.contains(':') && part.len() > 2)
    };
    // Almost no path is, so the second look costs nothing.
    is_it(path) && is_it(without_options(path))
}

/// A program without what follows its `.exe`, as a task can have its arguments
/// in the same text. `C:\a.exe \b.exe` is a path as a whole.
pub(crate) fn without_options(path: &str) -> &str {
    let mut ends = word_ends(path).filter(|&end| ends_with_exe(&path[..end]));
    let end = ends.find(|&end| {
        let after = path[end..].trim_start();
        !after.is_empty() && !after.starts_with('\\')
    });
    end.map_or(path, |end| &path[..end])
}

/// A command line, for finding the same one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Command {
    /// Lower case and with its extension, with `%windir%` for that folder on
    /// the drive of Windows. Without a folder when the command gives none, and
    /// after `\\?\` when it only looks like one in a known folder.
    pub path: String,
    /// Without what quotes and blanks they are written with.
    pub arguments: String,
}

/// The drive that Windows runs from, in lower case.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Drive(Option<char>);

impl Drive {
    /// For what is compared before the drive is known, or whatever it is.
    pub const ANY: Drive = Drive(None);

    pub fn new(letter: char) -> Drive {
        Drive(Some(letter))
    }

    pub fn is(self, letter: char) -> bool {
        self.0.is_none_or(|own| own == letter)
    }

    pub fn command(self, command: &str) -> Command {
        self.read(command, false)
    }

    /// The command of a service or a task, whose program is the path of a file:
    /// `a.exe.` is not `a.exe`, and neither is `"a.exe "`.
    pub fn installed(self, command: &str) -> Command {
        self.read(command, true)
    }

    fn read(self, command: &str, exact: bool) -> Command {
        let command = normal(command);
        let (program, arguments) = split_command(&command);
        let path = resolved(program, exact);
        let mut path = if is_literal(program, exact) {
            format!(r"\\?\{path}")
        } else {
            self.windir(&path)
        };
        // A service can leave it out. What a variable stands for has its own.
        let name = file_name(&path);
        if !name.is_empty() && !name.contains('.') && !name.ends_with('%') {
            path.push_str(".exe");
        }
        let arguments = self.windir(arguments).replace('"', "");
        let words: Vec<_> = arguments.split_whitespace().collect();
        Command {
            path,
            arguments: words.join(" "),
        }
    }

    /// A program alone, by its whole path.
    pub fn program(self, image: &str) -> Command {
        self.read(&format!("\"{image}\""), true)
    }

    /// `c:\windows` as `%windir%`, wherever it stands.
    fn windir(self, text: &str) -> String {
        const ROOT: &str = r":\windows";
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find(ROOT) {
            let (before, after) = (&rest[..at], &rest[at + ROOT.len()..]);
            let ends = after.chars().next().is_none_or(|c| !c.is_alphanumeric());
            match before.char_indices().next_back() {
                Some((drive, c)) if ends && c.is_ascii_alphabetic() && self.is(c) => {
                    out.push_str(&before[..drive]);
                    out.push_str("%windir%");
                }
                _ => out.push_str(&rest[..at + ROOT.len()]),
            }
            rest = after;
        }
        out.push_str(rest);
        out
    }
}

impl Command {
    /// Whether the path only looks like one in a known folder.
    pub fn is_literal(&self) -> bool {
        self.path.starts_with(r"\\?\")
    }

    /// As one text, with `program` in the place of the path.
    pub fn of(&self, program: &str) -> String {
        format!("{program} {}", self.arguments).trim().to_owned()
    }

    /// Takes out the service that svchost.exe is told to run, `-s name`.
    pub fn take_service(&mut self) -> Option<String> {
        self.take("-s")
    }

    /// Takes out `flag` and the word after it.
    pub fn take(&mut self, flag: &str) -> Option<String> {
        let mut words = self.arguments.split(' ');
        let before: Vec<_> = words.by_ref().take_while(|word| *word != flag).collect();
        let name = words.next()?.to_owned();
        let rest: Vec<_> = before.into_iter().chain(words).collect();
        self.arguments = rest.join(" ");
        Some(name)
    }
}

/// What follows the last variable in `text` whose value is not known.
pub(super) fn after_variable(text: &str) -> Option<&str> {
    let mut found = None;
    let mut rest = text;
    while let Some((_, after)) = rest.split_once('%') {
        rest = after;
        let Some((name, after)) = after.split_once('%') else {
            break;
        };
        let odd = |c: char| c.is_whitespace() || matches!(c, '\\' | '/' | ':' | '"');
        if !name.is_empty() && !name.contains(odd) {
            rest = after;
            if name != "windir" {
                found = Some(after);
            }
        }
    }
    found
}

/// Whether part of a path is a name as DOS had them, `progra~1`.
pub(super) fn is_short(path: &str) -> bool {
    path.split('\\').any(|part| short_start(part).is_some())
}

/// What comes before the `~1` of a short name.
fn short_start(part: &str) -> Option<&str> {
    let stem = part.split_once('.').map_or(part, |(stem, _)| stem);
    let (start, number) = stem.rsplit_once('~')?;
    let is_number = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
    (is_number && !start.is_empty()).then_some(start)
}

/// A path as short names would give it, but for their numbers. Different
/// paths can have the same.
pub(super) fn shortened(path: &str) -> String {
    let shorten = |part: &str| {
        let (stem, extension) = part.rsplit_once('.').unwrap_or((part, ""));
        let extension: String = extension.chars().take(3).collect();
        if let Some(start) = short_start(part) {
            return format!("{start}~.{extension}");
        }
        let fits = |c: char| !matches!(c, ' ' | '.');
        if stem.chars().count() <= 8 && stem.chars().all(fits) {
            return format!("{stem}.{extension}");
        }
        let start: String = stem.chars().filter(|&c| fits(c)).take(6).collect();
        format!("{start}~.{extension}")
    };
    let parts: Vec<_> = path.split('\\').map(shorten).collect();
    parts.join(r"\")
}

/// The variables that every service gets, besides those in [`normal`]. `?` is
/// the drive Windows runs from.
const VARIABLES: [(&str, &str); 10] = [
    ("%systemdrive%", "?:"),
    ("%systemroot%", r"?:\windows"),
    ("%windir%", r"?:\windows"),
    ("%programdata%", r"?:\programdata"),
    ("%allusersprofile%", r"?:\programdata"),
    ("%programfiles%", r"?:\program files"),
    ("%programw6432%", r"?:\program files"),
    ("%programfiles(x86)%", r"?:\program files (x86)"),
    ("%public%", r"?:\users\public"),
    ("%comspec%", r"?:\windows\system32\cmd.exe"),
];

/// A service's command as Windows starts it, in lower case.
pub(crate) fn expand(command: &str, drive: char) -> String {
    let mut text = command.to_lowercase();
    for (name, value) in VARIABLES {
        if text.contains(name) {
            text = text.replace(name, &value.replace('?', &drive.to_string()));
        }
    }
    text
}

/// The drive of a path under `\Windows\System32`.
pub(super) fn system_drive(path: &str) -> Option<char> {
    let mut chars = path.chars();
    let drive = chars.next().filter(char::is_ascii_alphabetic)?;
    let folder = chars.as_str().get(..19)?;
    let is_system = folder.eq_ignore_ascii_case(r":\windows\system32\");
    is_system.then(|| drive.to_ascii_lowercase())
}

pub(crate) fn same_path(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || Drive::ANY.program(a) == Drive::ANY.program(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_cut_between_characters_and_never_within_an_escape() {
        assert_eq!(one_line(" ab\u{202e}\r\nc ", 200), r"ab\u{202e}\r\nc");
        assert_eq!(one_line("abcdef", 6), "abcdef");
        assert_eq!(one_line("abcdefg", 6), "abc...");
        assert_eq!(one_line("ab\u{202e}\u{202e}", 12), "ab...");
        let blank = ['\u{3164}', '\u{ffa0}', '\u{2800}', '\u{e0101}', '\u{34f}'];
        for c in blank {
            assert!(one_line(&format!("a{c}b"), 200).is_ascii(), "{c:?}");
        }
    }

    #[test]
    fn a_program_is_named_by_a_command_line_in_any_form() {
        let tool = r"C:\a b\My Tool.exe";
        let pwsh = r"C:\a\pwsh.exe";
        for (line, image, is_named) in [
            (r"C:\a b\my tool.exe -x", tool, true),
            (r#""C:\a b\My Tool" -x"#, tool, true),
            (r"C:\a\pwsh.dll", pwsh, true),
            ("pwsh -c x", pwsh, true),
            ("PWSH", pwsh, true),
            ("pwsh_ise.exe", pwsh, false),
            ("xpwsh.exe", pwsh, false),
            (r"C:\a\tool.exe", tool, false),
            ("x", "", false),
        ] {
            assert_eq!(names_program(line, image), is_named, "{line}");
        }
    }

    #[test]
    fn a_program_ends_at_its_quote_or_its_extension() {
        for (command, program, arguments) in [
            (r#""C:\a b\c.exe" -x"#, r"C:\a b\c.exe", "-x"),
            (r"C:\a b\c.EXE  -x y", r"C:\a b\c.EXE", "-x y"),
            (r"C:\a.exe.d\b.exe -x", r"C:\a.exe.d\b.exe", "-x"),
            ("cmd /c a.exe", "cmd", "/c a.exe"),
            (r"C:\w\cmd /c C:\a.exe", r"C:\w\cmd", r"/c C:\a.exe"),
            (r"C:\w\cmd C:\a.exe", r"C:\w\cmd", r"C:\a.exe"),
            (r"C:\w\run -x a.exe", r"C:\w\run", "-x a.exe"),
            (r"C:\a - b\c.exe -x", r"C:\a - b\c.exe", "-x"),
            ("cmd /c dir", "cmd", "/c dir"),
            ("\"unclosed x", "unclosed", "x"),
            ("", "", ""),
        ] {
            assert_eq!(split_command(command), (program, arguments), "{command}");
        }
    }

    #[test]
    fn paths_compare_whatever_the_way_they_are_written() {
        let path = |command| Drive::ANY.command(command).path;
        let key = path(r"C:\Windows\System32\a.exe");
        for same in [
            r"%SystemRoot%\system32\A.EXE",
            r"%windir%\system32\a.exe",
            r"\SystemRoot\System32\a.exe -k b",
            r"\??\d:\windows\system32\a",
            r"system32\a.exe",
            r"C:/Windows/.\x\..\System32\\a.exe. -x",
        ] {
            assert_eq!(path(same), key, "{same}");
            // In quotes, too, but for what stands behind the program.
            let program = same.split(" -").next().unwrap();
            let path = Drive::ANY.program(program).path;
            // The name of a file has all that is in it.
            assert_eq!(path == key, !program.ends_with('.'), "{same}");
        }
        let own = r"C:\Windows\System32\a.exe";
        let quoted = format!("\"{own} \" -x");
        assert_eq!(Drive::ANY.command(&quoted).path, key);
        for odd in [format!("{own} "), format!("{own}."), format!("{own}. ")] {
            assert_ne!(Drive::ANY.program(&odd).path, key, "{odd:?}");
            assert!(!same_path(&odd, own), "{odd:?}");
            assert!(same_path(&odd, &odd.to_uppercase()), "{odd:?}");
        }
        for other in [
            r"C:\Windows2\System32\a.exe",
            r"C:\System32\a.exe",
            "a.exe",
            // Folders that anyone can make look like it.
            r"C:\Windows \System32\a.exe",
            r"C:\Windows\System32 \a.exe",
            r"C:\Windows.\System32\a.exe",
            r"C:\Windows\...\System32\a.exe",
            r"C:\Windows\ \System32\a.exe",
            // Another file in the same place.
            r"C:\Windows\System32\a.exe:b.exe",
            // Finding N1: Windows splits a command at the blanks of ASCII.
            "C:\\Windows\\System32\\a.exe\u{a0}",
            "C:\\Windows\\System32\\a.exe\u{a0} -x",
            "\"C:\\Windows\\System32\\a.exe\u{2003}\" -x",
            "C:\\Windows\u{a0}\\System32\\a.exe",
        ] {
            assert_ne!(path(other), key, "{other}");
        }
        // The arguments of a task can be in the text of its program.
        for with in [r"C:\Windows\a.exe /x", r"C:\Windows\a.exe -o c:\b "] {
            let path = Drive::ANY.program(with).path;
            assert!(path.starts_with("%windir%"), "{path}");
        }
    }

    #[test]
    fn the_shell_of_a_service_is_known_by_its_variable() {
        let command = expand(r"%COMSPEC% /Q /c echo", 'c');
        assert_eq!(command, r"c:\windows\system32\cmd.exe /q /c echo");
    }

    #[test]
    fn a_service_name_is_taken_from_any_place() {
        for (command, name, rest) in [
            ("svchost -k a -p -s B", Some("b"), "-k a -p"),
            ("svchost -s b -k a", Some("b"), "-k a"),
            ("svchost -k a -s", None, "-k a -s"),
            ("svchost -k a -sb", None, "-k a -sb"),
            ("svchost", None, ""),
        ] {
            let mut command = Drive::ANY.command(command);
            assert_eq!(command.take_service().as_deref(), name);
            assert_eq!(command.arguments, rest);
        }
    }

    #[test]
    fn only_variables_whose_value_is_not_known_count() {
        for (text, after) in [
            (r"%a%\b\%c%d.exe", Some("d.exe")),
            ("%a%", Some("")),
            (r"%windir%\a.exe", None),
            (r"100% \a% b", None),
            (r"100% %a%\b", Some(r"\b")),
            ("%", None),
            ("%%", None),
        ] {
            assert_eq!(after_variable(text), after, "{text}");
        }
    }

    #[test]
    fn a_short_name_is_that_of_the_long_one() {
        for (short, long) in [
            (
                r"c:\progra~1\evilpr~2.exe",
                r"c:\program files\evil program.exe",
            ),
            ("ab~1.exe", "a b.exe"),
            ("a~12.htm", "a .html"),
        ] {
            assert!(is_short(short) && !is_short(long));
            assert_eq!(shortened(short), shortened(long));
        }
        for path in ["~1.exe", "a~b.exe", "a~", r"%windir%\a.exe", ""] {
            assert!(!is_short(path), "{path}");
        }
    }
}
