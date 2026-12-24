// commander.js, which the official CLI uses, accepts global options anywhere,
// and lets a command take over from the first option it does not know

pub struct Command {
    pub name: &'static str,
    pub args: &'static [&'static str],
    pub options: &'static [&'static str],
    pub subcommands: &'static [Self],
}

const fn command(
    name: &'static str,
    args: &'static [&'static str],
    options: &'static [&'static str],
) -> Command {
    Command {
        name,
        args,
        options,
        subcommands: &[],
    }
}

const RECEIVE: Command = command(
    "receive",
    &["<url>"],
    &[
        "--password <password>",
        "--passwordenv <passwordenv>",
        "--passwordfile <passwordfile>",
        "--obj",
        "--output <location>",
    ],
);

const ENCODED: &str = "[encodedJson]";
const ORGANIZATION: &str = "--organizationid <organizationid>";
const PASSWORD_ENV: &str = "--passwordenv <passwordenv>";
const PASSWORD_FILE: &str = "--passwordfile <passwordfile>";

const PROGRAM: Command = Command {
    name: "",
    args: &[],
    options: &[
        "--pretty",
        "--raw",
        "--response",
        "--cleanexit",
        "--quiet",
        "--nointeraction",
        "--session <session>",
        "-v, --version",
    ],
    subcommands: &[
        command(
            "login",
            &["[email]", "[password]"],
            &[
                "--method <method>",
                "--code <code>",
                "--sso [identifier]",
                "--apikey",
                PASSWORD_ENV,
                PASSWORD_FILE,
                "--check",
            ],
        ),
        command("logout", &[], &[]),
        command("lock", &[], &[]),
        command(
            "unlock",
            &["[password]"],
            &["--check", PASSWORD_ENV, PASSWORD_FILE],
        ),
        command("sync", &[], &["-f, --force", "--last"]),
        command(
            "generate",
            &[],
            &[
                "-u, --uppercase",
                "-l, --lowercase",
                "-n, --number",
                "-s, --special",
                "-p, --passphrase",
                "--length <length>",
                "--words <words>",
                "--minNumber <count>",
                "--minSpecial <count>",
                "--separator <separator>",
                "-c, --capitalize",
                "--includeNumber",
                "--ambiguous",
            ],
        ),
        command("encode", &[], &[]),
        command(
            "config",
            &["<setting>", "[value]"],
            &[
                "--web-vault <url>",
                "--api <url>",
                "--identity <url>",
                "--icons <url>",
                "--notifications <url>",
                "--events <url>",
                "--key-connector <url>",
            ],
        ),
        command("status", &[], &[]),
        command("sdk-version", &[], &[]),
        command("update", &[], &[]),
        command("completion", &[], &["--shell <shell>"]),
        command("confirm", &["<object>", "<id>"], &[ORGANIZATION]),
        command("report", &["<object>"], &["--no-check-exposed"]),
        command(
            "serve",
            &[],
            &[
                "--hostname <hostname>",
                "--port <port>",
                "--disable-origin-protection",
            ],
        ),
        command(
            "list",
            &["<object>"],
            &[
                "--search <search>",
                "--url <url>",
                "--folderid <folderid>",
                "--collectionid <collectionid>",
                ORGANIZATION,
                "--trash",
                "--archived",
            ],
        ),
        command(
            "get",
            &["<object>", "<id>"],
            &["--itemid <itemid>", "--output <output>", ORGANIZATION],
        ),
        command(
            "create",
            &["<object>", ENCODED],
            &["--file <file>", "--itemid <itemid>", ORGANIZATION],
        ),
        command("edit", &["<object>", "<id>", ENCODED], &[ORGANIZATION]),
        command(
            "delete",
            &["<object>", "<id>"],
            &["--itemid <itemid>", ORGANIZATION, "-p, --permanent"],
        ),
        command("restore", &["<object>", "<id>"], &[]),
        command("archive", &["<object>", "<id>"], &[]),
        command("move", &["<id>", "<organizationId>", ENCODED], &[]),
        command("share", &["<id>", "<organizationId>", ENCODED], &[]),
        command(
            "export",
            &[],
            &[
                "--output <output>",
                "--format <format>",
                "--password [password]",
                ORGANIZATION,
            ],
        ),
        command(
            "import",
            &["[format]", "[input]"],
            &[
                "--formats",
                ORGANIZATION,
                "--keyfile <keyfile>",
                PASSWORD_ENV,
                PASSWORD_FILE,
            ],
        ),
        Command {
            name: "send",
            args: &["<data>"],
            options: &[
                "-f, --file",
                "-d, --deleteInDays <days>",
                "--password <password>",
                "--emails <emails>",
                "-a, --maxAccessCount <amount>",
                "--hidden",
                "-n, --name <name>",
                "--notes <notes>",
                "--fullObject",
            ],
            subcommands: &[
                command("list", &[], &[]),
                command("template", &["<object>"], &[]),
                command("get", &["<id>"], &["--output <output>", "--text"]),
                RECEIVE,
                command(
                    "create",
                    &[ENCODED],
                    &["--file <path>", "--text <text>", "--hidden"],
                ),
                command("edit", &[ENCODED], &["--itemid <itemid>"]),
                command("remove-password", &["<id>"], &[]),
                command("delete", &["<id>"], &[]),
            ],
        },
        RECEIVE,
    ],
};

// in the official CLI, but not here
const UNSUPPORTED: &[&str] = &["device-approval"];

#[derive(Debug, Default)]
pub struct Line {
    pub command: Vec<&'static str>,
    pub args: Vec<String>,
    options: Vec<(&'static str, String)>,
}

impl Line {
    pub fn flag(&self, name: &str) -> bool {
        self.options.iter().any(|(n, _)| *n == name)
    }

    pub fn value(&self, name: &str) -> Option<&str> {
        self.options
            .iter()
            .rev()
            .find(|(n, _)| *n == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn set(&mut self, name: &'static str, value: &str) {
        self.options.push((name, value.to_string()));
    }

    pub fn arg(&self, i: usize) -> Option<&str> {
        self.args.get(i).map(String::as_str)
    }

    // every global flag can also come from the environment, as BW_RAW=true
    pub fn global(&self, name: &str) -> bool {
        self.flag(name)
            || std::env::var(format!("BW_{}", name.to_uppercase()))
                .is_ok_and(|v| v == "true" || name == "cleanexit")
    }
}

#[derive(Debug)]
pub enum Parsed {
    Run(Line),
    Help(String),
    Version,
}

pub fn parse(argv: &[String]) -> Result<Parsed, String> {
    let mut line = Line::default();
    let mut current = &PROGRAM;
    let mut operands = vec![];
    let mut unknown = argv.to_vec();
    loop {
        let (more, rest) =
            split(unknown, current.options, &mut line.options)?;
        operands.extend(more);
        unknown = rest;
        if line.flag("version") {
            return Ok(Parsed::Version);
        }
        let Some(name) = operands.first() else {
            break;
        };
        let Some(next) =
            current.subcommands.iter().find(|c| c.name == name.as_str())
        else {
            break;
        };
        operands.remove(0);
        line.command.push(next.name);
        current = next;
    }
    if unknown.iter().any(|a| a == "-h" || a == "--help")
        || (line.command.is_empty()
            && operands.first().is_some_and(|c| c == "help"))
    {
        return Ok(Parsed::Help(help(&line.command, current)));
    }
    if line.command.is_empty() {
        if let Some(name) = operands.first() {
            return Err(if UNSUPPORTED.contains(&name.as_str()) {
                format!("`bw {name}` is not supported by rbw's bw.")
            } else {
                format!(
                    "Invalid command: {name}\nSee --help for a list of \
                     available commands."
                )
            });
        }
    }
    if let Some(option) = unknown.first() {
        return Err(format!("error: unknown option '{option}'"));
    }
    if line.command.is_empty() {
        return Err(help(&line.command, current));
    }
    if let Some(missing) = current
        .args
        .get(operands.len())
        .filter(|a| a.starts_with('<'))
    {
        return Err(format!(
            "error: missing required argument '{}'",
            missing.trim_matches(['<', '>'])
        ));
    }
    if operands.len() > current.args.len() {
        let expected = current.args.len();
        return Err(format!(
            "error: too many arguments for '{}'. Expected {expected} \
             argument{} but got {}.",
            current.name,
            if expected == 1 { "" } else { "s" },
            operands.len()
        ));
    }
    line.args = operands;
    Ok(Parsed::Run(line))
}

// the line that a request to `bw serve` stands for
pub fn from_request(
    path: &[&str],
    args: Vec<String>,
    query: &[(String, String)],
) -> Line {
    let mut line = Line {
        args,
        ..Line::default()
    };
    let mut current = &PROGRAM;
    for name in path {
        // unwrap is safe because the paths are those of the routes
        current = current
            .subcommands
            .iter()
            .find(|c| c.name == *name)
            .unwrap();
        line.command.push(current.name);
    }
    for (name, value) in query {
        let spec = current
            .options
            .iter()
            .find(|spec| long_name(spec).eq_ignore_ascii_case(name));
        let Some(spec) = spec else {
            continue;
        };
        let is_on = value.is_empty() || value.eq_ignore_ascii_case("true");
        if spec.ends_with(['>', ']']) || is_on {
            line.set(long_name(spec), value);
        }
    }
    line
}

pub fn zsh_completion() -> String {
    format!("#compdef _bw bw\n\n{}", zsh_function("_bw", &PROGRAM))
}

fn zsh_function(name: &str, command: &Command) -> String {
    let mut args: Vec<String> = command
        .options
        .iter()
        .chain(&["-h, --help"])
        .flat_map(|spec| spec.split(' '))
        .filter(|word| word.starts_with('-'))
        .map(|word| format!("'{}'", word.trim_end_matches(',')))
        .collect();
    if command.subcommands.is_empty() {
        args.push("'*:file:_files'".to_string());
        return format!(
            "function {name} {{\n  _arguments {}\n}}\n",
            args.join(" ")
        );
    }
    args.push("'1: :->command' '*:: :->args'".to_string());
    let mut names = vec![];
    let mut cases = String::new();
    let mut functions = String::new();
    for sub in command.subcommands {
        let function = format!("{name}_{}", sub.name);
        names.push(sub.name);
        for part in ["        ", sub.name, ") ", &function, " ;;\n"] {
            cases.push_str(part);
        }
        functions.push('\n');
        functions.push_str(&zsh_function(&function, sub));
    }
    format!(
        "function {name} {{
  local state line
  _arguments -C {}
  case $state in
    command) _values command {} ;;
    args)
      case $words[1] in
{cases}      esac
      ;;
  esac
}}
{functions}",
        args.join(" "),
        names.join(" ")
    )
}

// an option spec is written as in commander: "-n, --name <value>"
fn long_name(spec: &'static str) -> &'static str {
    spec.split(' ')
        .find_map(|word| word.strip_prefix("--"))
        .unwrap_or(spec)
}

fn find(options: &[&'static str], arg: &str) -> Option<&'static str> {
    options.iter().copied().find(|spec| {
        spec.split(' ')
            .any(|word| word.trim_end_matches(',') == arg)
    })
}

fn split(
    argv: Vec<String>,
    options: &[&'static str],
    found: &mut Vec<(&'static str, String)>,
) -> Result<(Vec<String>, Vec<String>), String> {
    let looks_like_option = |arg: &str| arg.len() > 1 && arg.starts_with('-');
    let mut operands = vec![];
    let mut unknown = vec![];
    let mut argv = std::collections::VecDeque::from(argv);
    while let Some(arg) = argv.pop_front() {
        if arg == "--" {
            if unknown.is_empty() {
                operands.extend(argv);
            } else {
                unknown.push(arg);
                unknown.extend(argv);
            }
            break;
        }
        if let Some(spec) = find(options, &arg) {
            let value = if spec.ends_with('>') {
                argv.pop_front().ok_or_else(|| {
                    format!("error: option '{spec}' argument missing")
                })?
            } else if spec.ends_with(']')
                && argv.front().is_some_and(|next| !looks_like_option(next))
            {
                argv.pop_front().unwrap_or_default()
            } else {
                String::new()
            };
            found.push((long_name(spec), value));
            continue;
        }
        if let Some((name, value)) =
            arg.split_once('=').filter(|_| arg.starts_with("--"))
        {
            if let Some(spec) =
                find(options, name).filter(|s| s.ends_with(['>', ']']))
            {
                found.push((long_name(spec), value.to_string()));
                continue;
            }
        } else if arg.starts_with('-')
            && !arg.starts_with("--")
            && arg.chars().count() > 2
        {
            // -uln is -u -l -n, and -nfoo is -n foo
            let first = arg.chars().nth(1).map_or(1, |c| 1 + c.len_utf8());
            if let Some(spec) = find(options, &arg[..first]) {
                if spec.ends_with(['>', ']']) {
                    found.push((long_name(spec), arg[first..].to_string()));
                } else {
                    found.push((long_name(spec), String::new()));
                    argv.push_front(format!("-{}", &arg[first..]));
                }
                continue;
            }
        }
        if looks_like_option(&arg) || !unknown.is_empty() {
            unknown.push(arg);
        } else {
            operands.push(arg);
        }
    }
    Ok((operands, unknown))
}

fn help(path: &[&str], command: &Command) -> String {
    let mut usage = vec!["bw"];
    usage.extend(path);
    usage.push("[options]");
    if !command.subcommands.is_empty() {
        usage.push("[command]");
    }
    usage.extend(command.args);
    let mut lines = vec![
        format!("Usage: {}", usage.join(" ")),
        String::new(),
        "Options:".to_string(),
    ];
    for option in command.options.iter().chain(&["-h, --help"]) {
        lines.push(format!("  {option}"));
    }
    if !command.subcommands.is_empty() {
        lines.push("\nCommands:".to_string());
        for sub in command.subcommands {
            lines.push(format!("  {} {}", sub.name, sub.args.join(" ")));
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod test {
    use super::*;

    fn run(args: &str) -> Line {
        match parse(&args.split(' ').map(str::to_string).collect::<Vec<_>>())
        {
            Ok(Parsed::Run(line)) => line,
            other => panic!("{args}: {other:?}"),
        }
    }

    fn error(args: &str) -> String {
        parse(&args.split(' ').map(str::to_string).collect::<Vec<_>>())
            .unwrap_err()
    }

    #[test]
    fn parses_like_commander() {
        let line = run("list items --search git --session x --pretty");
        assert_eq!(line.command, ["list"]);
        assert_eq!(line.args, ["items"]);
        assert_eq!(line.value("search"), Some("git"));
        assert_eq!(line.value("session"), Some("x"));
        assert!(line.flag("pretty"));

        let line = run("generate -uln --length=20");
        assert!(line.flag("uppercase") && line.flag("number"));
        assert!(!line.flag("special"));
        assert_eq!(line.value("length"), Some("20"));

        // send takes the options it shares with its subcommands
        let line = run("send receive https://x/#a/b --password p --obj");
        assert_eq!(line.command, ["send", "receive"]);
        assert_eq!(line.value("password"), Some("p"));
        assert!(line.flag("obj"));
        assert_eq!(run("get item -- -x").args, ["item", "-x"]);
    }

    #[test]
    fn a_query_gives_options() {
        let query = |pairs: &[(&str, &str)]| {
            let pairs: Vec<_> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            from_request(&["list"], vec!["items".to_string()], &pairs)
        };
        let line = query(&[("organizationId", "x"), ("trash", "True")]);
        assert_eq!(line.command, ["list"]);
        assert_eq!(line.value("organizationid"), Some("x"));
        assert!(line.flag("trash"));
        // not an option of list, and not turned on
        let line = query(&[("session", "x"), ("trash", "false")]);
        assert_eq!(line.value("session"), None);
        assert!(!line.flag("trash"));
    }

    #[test]
    fn completes_every_command() {
        let script = zsh_completion();
        for name in ["_bw_send_create", "_bw_serve", "'--organizationid'"] {
            assert!(script.contains(name), "{name}");
        }
    }

    // the messages of bw 2026.11.2
    #[test]
    fn reports_like_commander() {
        for (args, message) in [
            ("get", "error: missing required argument 'object'"),
            ("get item", "error: missing required argument 'id'"),
            (
                "get item a b",
                "error: too many arguments for 'get'. Expected 2 arguments \
                 but got 3.",
            ),
            (
                "list items --search",
                "error: option '--search <search>' argument missing",
            ),
            ("list items --bogus", "error: unknown option '--bogus'"),
            ("--bogus", "error: unknown option '--bogus'"),
            (
                "lst",
                "Invalid command: lst\nSee --help for a list of available \
                 commands.",
            ),
        ] {
            assert_eq!(error(args), message, "{args}");
        }
    }
}
