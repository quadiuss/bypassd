"""Entry point for `python -m bypassd` and for the one-file bundles (.pyz on Linux)."""
import sys

if len(sys.argv) > 1 and sys.argv[1] in ("install", "uninstall") and sys.platform != "win32":
    from bypassd import selfinstall
    sys.exit(selfinstall.main(sys.argv[1:]))
if len(sys.argv) > 1 and sys.argv[1] in ("install", "uninstall", "register", "unregister") \
        and sys.platform == "win32":
    from bypassd import winsetup
    sys.exit(winsetup.main(sys.argv[1:]))

from bypassd.cli import main

sys.exit(main())
