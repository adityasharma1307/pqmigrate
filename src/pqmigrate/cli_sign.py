"""`pqmigrate sign` and `pqmigrate verify`: a thin wrapper over qknot.

qknot is an optional dependency (`pip install 'pqmigrate[sign]'`), so the scanner stays
light. pqmigrate does not contain any signing code: it runs the installed qknot command
line with arguments taken from qknot 2.0.0's documented `sign` and `verify` commands.
Only the hybrid suites qknot ships are offered; there is no SLH-DSA signing backend.
"""

import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path

import click

SUITES = ("ed25519+ml-dsa-87", "ed25519+ml-dsa-65", "ed25519+ml-dsa-44")
MODES = ("strict", "classical", "pqc")
MISSING = (
    "Signing needs qknot, which is not installed. Install the signing extra with "
    '"pip install \'pqmigrate[sign]\'" (with pipx: "pipx inject pqmigrate qknot"), '
    "then run this command again."
)


class QknotAdapter:
    """The only place that knows qknot's command line, so a change there is one edit here."""

    module = "qknot"

    def available(self) -> bool:
        try:
            return find_spec(self.module) is not None
        except (ImportError, ValueError):
            return False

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

    def run(self, args: list[str]) -> int:
        return subprocess.run([sys.executable, "-m", self.module, *args], check=False).returncode


ADAPTER = QknotAdapter()


def _default_bundle(artefact: Path) -> Path:
    return artefact.with_name(artefact.name + ".sigstore.json")


def _run(args: list[str]) -> None:
    if not ADAPTER.available():
        raise click.ClickException(MISSING)
    code = ADAPTER.run(args)
    if code:
        raise click.exceptions.Exit(code)


_ARTEFACT = click.Path(exists=True, path_type=Path)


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
def sign_command(
    artefact: Path,
    bundle: Path | None,
    suite: str,
    name: str | None,
    context: str,
    keys_out: Path | None,
    allow_network: bool,
) -> None:
    """Sign ARTEFACT with a hybrid Ed25519 + ML-DSA signature using qknot."""
    _run(
        ADAPTER.sign_args(
            artefact,
            bundle or _default_bundle(artefact),
            suite=suite,
            name=name or artefact.name,
            context=context,
            keys_out=keys_out,
            allow_network=allow_network,
        )
    )


@click.command("verify")
@click.argument("artefact", type=_ARTEFACT)
@click.option(
    "--bundle", type=click.Path(path_type=Path), help="Bundle path [ARTEFACT.sigstore.json]."
)
@click.option("--context", default="", help="Must match the value used when signing.")
@click.option("--mode", type=click.Choice(MODES), default="strict", show_default=True)
def verify_command(artefact: Path, bundle: Path | None, context: str, mode: str) -> None:
    """Verify ARTEFACT against a qknot hybrid signature bundle."""
    _run(
        ADAPTER.verify_args(
            artefact, bundle or _default_bundle(artefact), context=context, mode=mode
        )
    )
