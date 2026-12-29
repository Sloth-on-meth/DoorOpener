"""Write config.ini without losing the comments and layout of the existing file.

ConfigParser.write() regenerates the whole file, which drops every comment. render() edits the current
text instead: only lines whose value really changed are touched.
"""

import io
import re
from configparser import DEFAULTSECT, Error, RawConfigParser

_COMMENT = ("#", ";")
_OPTION_PREFIX = re.compile(r"\s*(?P<key>.*?)\s*[=:][^\S\r\n]*")
_SECTION = re.compile(r"\[(?P<name>.+)\]")
# ConfigParser reads a continuation line starting with # or ; as a comment, so those get a backslash
# in the file. Existing backslashes before them are escaped too, which makes this reversible.
_NEEDS_ESCAPE = re.compile(r"\\*[#;]")
_ESCAPED = re.compile(r"\\+[#;]")


def _value_lines(value) -> list:
    return [line.strip() for line in str(value).replace("\r\n", "\n").replace("\r", "\n").split("\n")]


def _unescape(value: str) -> str:
    first, *rest = value.split("\n")
    return "\n".join([first, *(line[1:] if _ESCAPED.match(line) else line for line in rest)])


def unescape_values(config) -> None:
    """Undo the escaping of render() in a config that was just read from disk."""
    for section, options in _own_options(config).items():
        for option, value in options.items():
            if _unescape(value) != value:
                config.set(section, option, _unescape(value))


def _own_options(config) -> dict:
    """{section: {option: value}} without the values a section merely inherits from [DEFAULT]."""
    defaults = dict(config.defaults())
    result = {DEFAULTSECT: defaults}
    for section in config.sections():
        items = config.items(section, raw=True)
        result[section] = {k: v for k, v in items if k not in defaults or defaults[k] != v}
    return result


def _comparable(options_by_section: dict) -> dict:
    """What survives a round trip: no empty sections, no whitespace around lines."""
    return {
        section: {k: "\n".join(_value_lines(v)).strip() for k, v in options.items()}
        for section, options in options_by_section.items()
        if options
    }


def _parse(text: str) -> dict:
    parser = RawConfigParser()
    parser.read_file(io.StringIO(text, newline=None))
    unescape_values(parser)
    return _comparable(_own_options(parser))


def _format(prefix: str, value, eol: str) -> list:
    """The file lines for one option. ``prefix`` is everything up to the value, e.g. "notice = "."""
    first, *rest = _value_lines(value)
    indent = prefix[: len(prefix) - len(prefix.lstrip())] + "\t"
    lines = [(prefix + first).rstrip() + eol]
    for line in rest:
        if _NEEDS_ESCAPE.match(line):
            line = "\\" + line
        lines.append((indent + line if line else "") + eol)
    return lines


def _scan(lines: list, optionxform) -> tuple:
    """Locate sections and options, following ConfigParser's own line rules.

    Returns ({section: index of its header}, {(section, option): indexes of its lines}). Comments
    between the lines of a multi-line value are not part of the option.
    """
    headers, options = {}, {}
    section = current = None
    option_indent = 0
    blanks = []
    for i, line in enumerate(lines):
        text = line.strip()
        if text.startswith(_COMMENT):
            continue
        if not text:
            blanks.append(i)
            continue
        indent = len(line) - len(line.lstrip())
        if current is not None and indent > option_indent:
            current.extend([*blanks, i])  # blank lines only belong to a value that goes on after them
            blanks = []
            continue
        blanks = []
        option_indent = indent
        header = _SECTION.match(text)
        if header:
            section, current = header["name"], None
            headers[section] = i
        else:
            current = options[(section, optionxform(_OPTION_PREFIX.match(line)["key"]))] = [i]
    return headers, options


def _edit(text: str, old: dict, new: dict, optionxform) -> str:
    lines = list(io.StringIO(text, newline=""))
    eol = "\r\n" if lines and lines[0].endswith("\r\n") else "\n"
    if lines and not lines[-1].endswith(("\n", "\r")):
        lines[-1] += eol
    headers, options = _scan(lines, optionxform)

    replaced = {}  # line index -> lines to write instead
    for (section, option), indexes in options.items():
        value = new.get(section, {}).get(option)
        if value == old.get(section, {}).get(option):
            continue
        replaced.update((i, []) for i in indexes)
        if value is not None:
            replaced[indexes[0]] = _format(_OPTION_PREFIX.match(lines[indexes[0]])[0], value, eol)

    added = {}  # line index -> lines to write after it
    tail = []
    for section, values in new.items():
        extra = []
        for option, value in values.items():
            if (section, option) not in options:
                extra += _format(f"{option} = ", value, eol)
        if not extra:
            continue
        if section in headers:
            added[max([headers[section], *(i for key, ix in options.items() if key[0] == section for i in ix)])] = extra
        else:
            tail += [eol] if lines or tail else []
            tail += [f"[{section}]{eol}", *extra]

    out = []
    for i, line in enumerate(lines):
        out += replaced.get(i, [line])
        out += added.get(i, [])
    return "".join(out + tail)


def render(current_text: str, config) -> str:
    """``current_text`` changed as little as possible so that it holds the values in ``config``.

    The result is parsed again before it is returned. If the current text can't be parsed, or the edit
    doesn't read back as ``config``, a clean file is generated: keeping the settings right matters more
    than keeping the comments.
    """
    new = _comparable(_own_options(config))
    try:
        old = _parse(current_text)
        edited = _edit(current_text, {s: old.get(s, {}) for s in {*old, *new}}, new, config.optionxform)
        if _parse(edited) == new:
            return edited
    except (Error, KeyError, TypeError):
        pass
    return _edit("", {}, new, config.optionxform)
