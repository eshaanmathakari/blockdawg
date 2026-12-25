"""Render only local failure classes and bounded integer counters for Actions."""
import json
from pathlib import Path
import sys


def summary(code, manifest):
    result = {'exitCode': code if type(code) is int and 0 <= code <= 255 else 1,
              'failure': 'capture_error'}
    if isinstance(manifest, dict):
        if manifest.get('status') == 'provider_blocked':
            result['failure'] = 'provider_blocked'
        elif code in (0, 2):
            result['failure'] = 'missing_report'
        for group, fields in [('usage', ('logicalAttempts', 'batchAttempts', 'estimatedCU')),
                              ('crawlStats', ('unservedCount', 'transfersCount', 'executionConflicts'))]:
            values = manifest.get(group)
            if isinstance(values, dict):
                for name in fields:
                    value = values.get(name)
                    if type(value) is int and 0 <= value <= 100000000:
                        result[name] = value
    return json.dumps(result, sort_keys=True)


if __name__ == '__main__':
    try:
        data = json.loads(Path(sys.argv[2]).read_text())
    except (OSError, ValueError, RecursionError):
        data = None
    print(summary(int(sys.argv[1]), data))
