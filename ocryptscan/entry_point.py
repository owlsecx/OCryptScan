from __future__ import annotations

import sys
import traceback

from .ansi_colour_system import C, color
from .cli_mode import cli_main
from .menu import main_menu

def main() -> None:
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
        except BrokenPipeError:
            try:
                sys.stdout.close()
            except Exception:
                pass
            sys.exit(0)
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except EOFError:
            # Ctrl-D / closed input at the menu: leave cleanly, no traceback
            print(color("\n\n  [✔] Goodbye! — owlsec.org\n", C.GREEN))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
