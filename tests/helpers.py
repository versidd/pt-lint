"""Petits outils partagés par les tests."""
import textwrap
from pathlib import Path

from ptlint.checks import run_checks
from ptlint.model import parse_device
from ptlint.network import Network

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "exemples"

CDP_HEADER = (
    "Capability Codes: R - Router, T - Trans Bridge, B - Source Route Bridge\n"
    "                  S - Switch, H - Host, I - IGMP, r - Repeater, P - Phone\n"
    "Device ID    Local Intrfce   Holdtme    Capability   Platform    Port ID\n"
)


def cdp(*rows):
    """Bloc « show cdp neighbors » à coller après une config."""
    return "\nX#show cdp neighbors\n" + CDP_HEADER + "\n".join(rows) + "\n"


def device(text, name="dev.txt"):
    return parse_device(textwrap.dedent(text), name)


def network(*texts):
    return Network([device(text, f"dev{index}.txt") for index, text in enumerate(texts)])


def findings(*texts):
    found, _ = run_checks(network(*texts), debug=True)
    return found


def rules(*texts):
    return {item.rule for item in findings(*texts)}
