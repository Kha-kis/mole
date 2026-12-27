"""Verify the namespace systemd actually entered before starting the client."""

import json
import os
import sys


def main(args):
    stage = 'ownership receipt'
    try:
        with open(args[0], encoding='utf-8') as receipt:
            expected = json.load(receipt)['namespace']
        stage = 'network namespace'
        current = os.stat('/proc/self/ns/net')
        if (expected != [current.st_dev, current.st_ino] or
                not all(type(value) is int for value in expected)):
            raise ValueError
    except (OSError, IndexError, KeyError, TypeError, ValueError) as error:
        reason = f'errno {error.errno}' if isinstance(error, OSError) else 'invalid'
        print(f'MOLE: cannot verify client {stage} ({reason}); refusing startup.', file=sys.stderr)
        return 78
    binary = '/usr/bin/qbittorrent-nox'
    os.execv(binary, [binary, *args[1:]])


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
