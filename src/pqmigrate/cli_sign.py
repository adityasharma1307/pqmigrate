"""`pqmigrate sign` and `pqmigrate verify`: a thin wrapper over qknot.

qknot is an optional dependency (`pip install 'pqmigrate[sign]'`), so the scanner stays
light. pqmigrate does not contain any signing code: it runs the installed `qknot` console
script (declared in qknot's pyproject as `qknot = "qknot.cli:app"`) with arguments taken from
qknot 2.0.0's documented `sign` and `verify` commands.

It never runs `python -m qknot`: that puts the working directory on sys.path and would execute
a planted `qknot/__main__.py`. Nor does it search PATH, which a checkout can steer (a
`node_modules/.bin` or a repo `bin` directory). The script is looked up only in the running
interpreter's own bin directory (as invoked, not resolved) and its scripts directory, where
`pip install 'pqmigrate[sign]'` puts it. `--qknot PATH` names any other command explicitly. It
runs from an empty temporary directory with a scrubbed environment.
Only the hybrid suites qknot ships are offered; there is no SLH-DSA signing backend.
"""

import os
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

import click

SUITES = ("ed25519+ml-dsa-87", "ed25519+ml-dsa-65", "ed25519+ml-dsa-44")
MODES = ("strict", "classical", "pqc")
MISSING = (
    "Signing needs the `qknot` command, which was not found in a trusted location: pqmigrate "
    "looks only beside the Python it runs on, and does not search PATH. Install the signing "
    'extra with "pip install \'pqmigrate[sign]\'" (with pipx: "pipx inject pqmigrate qknot"), '
    "then run this command again. pqmigrate does not run `python -m qknot`, because that would "
    "execute code from the current directory. To use a qknot you trust that is installed "
    "elsewhere, pass --qknot /path/to/qknot."
)
# Environment names that are kept; everything else, including every PYTHON* variable, is dropped.
_KEEP_ENV = (
    "HOME",
    "USERPROFILE",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "NO_COLOR",
)


# Console script names. On Windows only the .exe launcher pip writes is accepted: a .cmd or
# .bat file would be run through cmd.exe, which re-parses the arguments (artefact names).
EXECUTABLE_NAMES = ("qknot.exe",) if os.name == "nt" else ("qknot",)


def _trusted_directories() -> list[Path]:
    directories = [Path(os.path.abspath(sys.executable)).parent]
    scripts = _scripts_directory()
    if scripts is not None and scripts not in directories:
        directories.append(scripts)
    return directories


def _scripts_directory() -> Path | None:
    scripts = sysconfig.get_path("scripts")
    return Path(os.path.abspath(scripts)) if scripts else None


def _find(directory: Path) -> Path | None:
    for name in EXECUTABLE_NAMES:
        candidate = Path(os.path.abspath(directory / name))
        if candidate.is_file() and (os.name == "nt" or os.access(candidate, os.X_OK)):
            return candidate
    return None


def _absolute_path_entries() -> list[Path]:
    return [
        Path(entry)
        for entry in os.environ.get("PATH", "").split(os.pathsep)
        if entry and os.path.isabs(entry)
    ]


class QknotAdapter:
    """The only place that knows qknot's command line, so a change there is one edit here."""

    command = "qknot"

    def locate(self) -> Path | None:
        """Absolute path of the qknot console script beside the running interpreter, or None.

        Only the directory of the interpreter as invoked (not resolved, so a venv or pipx
        `bin/python` symlink to /usr/bin still means the venv's `bin`) and the interpreter's
        scripts directory are searched. PATH is not: a checkout can put its own `qknot` there
        (node_modules/.bin, a repo bin directory). Use --qknot for any other location.
        """
        for directory in _trusted_directories():
            found = _find(directory)
            if found is not None:
                return found
        return None

    def environment(self, executable: Path) -> dict[str, str]:
        env = {name: os.environ[name] for name in _KEEP_ENV if name in os.environ}
        trusted = [executable.parent, *_absolute_path_entries()]
        env["PATH"] = os.pathsep.join(str(entry) for entry in trusted)
        env["PYTHONNOUSERSITE"] = "1"
        env["PYTHONSAFEPATH"] = "1"
        return env

    def sign_args(
        self,
        artefact: Path,
        bundle: Path,
        *,
        suite: str,
        name: str,
        context: str,
        keys_out: Path | None,
        allow_network: bool,
    ) -> list[str]:
        args = ["sign", str(artefact), "--out", str(bundle), "--suite", suite, "--name", name]
        args += ["--context", context]
        if keys_out is not None:
            args += ["--keys-out", str(keys_out)]
        if not allow_network:
            # qknot fetches a NIST randomness beacon unless told not to.
            args.append("--no-beacon")
        return args

    def verify_args(self, artefact: Path, bundle: Path, *, context: str, mode: str) -> list[str]:
        return [
            "verify",
            str(artefact),
            "--bundle",
            str(bundle),
            "--context",
            context,
            "--mode",
            mode,
        ]

    def run(self, executable: Path, args: list[str]) -> int:
        # An empty temporary directory is the working directory, so nothing from the
        # caller's directory can be found by the child. All paths in args are absolute.
        with tempfile.TemporaryDirectory() as neutral:
            return subprocess.run(
                [str(executable), *args],
                cwd=neutral,
                env=self.environment(executable),
                check=False,
            ).returncode


ADAPTER = QknotAdapter()


def _default_bundle(artefact: Path) -> Path:
    return artefact.with_name(artefact.name + ".sigstore.json")


def _explicit(path: Path) -> Path:
    """The --qknot command: trusted because the user named it, but it must be an absolute
    path to an existing executable file (on Windows, a .exe; see EXECUTABLE_NAMES)."""
    if not path.is_absolute():
        raise click.BadParameter("must be an absolute path", param_hint="--qknot")
    if not path.is_file() or (os.name != "nt" and not os.access(path, os.X_OK)):
        raise click.BadParameter("must be an existing executable file", param_hint="--qknot")
    if os.name == "nt" and path.suffix.lower() != ".exe":
        raise click.BadParameter("must be a .exe file on Windows", param_hint="--qknot")
    return path


def _run(args: list[str], qknot: Path | None = None) -> None:
    if qknot is not None:
        executable: Path | None = _explicit(qknot)
    else:
        executable = ADAPTER.locate()
        if executable is None:
            raise click.ClickException(MISSING)
    code = ADAPTER.run(executable, args)
    if code:
        raise click.exceptions.Exit(code)


_ARTEFACT = click.Path(exists=True, path_type=Path)
_QKNOT = click.option(
    "--qknot",
    "qknot",
    type=click.Path(path_type=Path),
    help="Absolute path of the qknot command to run, instead of searching for it.",
)


def _absolute(path: Path | None) -> Path | None:
    return None if path is None else Path(os.path.abspath(path))


@click.command("sign")
@click.argument("artefact", type=_ARTEFACT)
@click.option(
    "--bundle", type=click.Path(path_type=Path), help="Bundle path [ARTEFACT.sigstore.json]."
)
@click.option("--suite", type=click.Choice(SUITES), default=SUITES[0], show_default=True)
@click.option("--name", help="Subject name recorded in the signature [artefact file name].")
@click.option("--context", default="", help="Domain separation; use the same value to verify.")
@click.option("--keys-out", type=click.Path(path_type=Path), help="Write the public keys here.")
@click.option(
    "--allow-network",
    is_flag=True,
    help="Let qknot fetch the NIST randomness beacon. Off by default: signing stays offline.",
)
@_QKNOT
def sign_command(
    artefact: Path,
    bundle: Path | None,
    suite: str,
    name: str | None,
    context: str,
    keys_out: Path | None,
    allow_network: bool,
    qknot: Path | None,
) -> None:
    """Sign ARTEFACT with a hybrid Ed25519 + ML-DSA signature using qknot."""
    artefact = Path(os.path.abspath(artefact))
    _run(
        ADAPTER.sign_args(
            artefact,
            _absolute(bundle) or _default_bundle(artefact),
            suite=suite,
            name=name or artefact.name,
            context=context,
            keys_out=_absolute(keys_out),
            allow_network=allow_network,
        ),
        qknot,
    )


@click.command("verify")
@click.argument("artefact", type=_ARTEFACT)
@click.option(
    "--bundle", type=click.Path(path_type=Path), help="Bundle path [ARTEFACT.sigstore.json]."
)
@click.option("--context", default="", help="Must match the value used when signing.")
@click.option("--mode", type=click.Choice(MODES), default="strict", show_default=True)
@_QKNOT
def verify_command(
    artefact: Path, bundle: Path | None, context: str, mode: str, qknot: Path | None
) -> None:
    """Verify ARTEFACT against a qknot hybrid signature bundle."""
    artefact = Path(os.path.abspath(artefact))
    _run(
        ADAPTER.verify_args(
            artefact, _absolute(bundle) or _default_bundle(artefact), context=context, mode=mode
        ),
        qknot,
    )
