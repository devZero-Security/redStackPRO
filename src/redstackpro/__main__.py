"""Let `python -m redstackpro` run the CLI.

The console script is the documented way in, but `python -m` is what you reach
for when the scripts directory is not on PATH, which is the normal state of a
fresh virtualenv on Windows and of a `pip install --user`. Without this the
package answered "cannot be directly executed", which reads like a broken
install rather than a missing entry point.

Same entry point as the `redstackpro` command, so the two cannot drift.
"""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
