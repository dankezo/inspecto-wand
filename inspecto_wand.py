#!/usr/bin/env python3
"""Inspecto Wand entry point (script and packaged exe share this).

  InspectoWand.exe              setup GUI
  InspectoWand.exe --monitor    monitor GUI (live log + galaxy gem)
  InspectoWand.exe --companion [config]   headless companion loop
  InspectoWand.exe --version
"""
import sys


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--version" in argv:
        from inspecto_companion import VERSION
        print("Inspecto Wand %s" % VERSION)
        return 0
    if argv and argv[0] == "--companion":
        from inspecto_companion import main as companion_main
        return companion_main(["inspecto_companion.py"] + argv[1:])
    from inspecto_setup import main as gui_main
    return gui_main(argv)


if __name__ == "__main__":
    sys.exit(main())
