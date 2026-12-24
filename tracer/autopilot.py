"""Manual, fixed-window historical jobs and owner-authorized local review."""
import argparse
from collections import Counter
from fractions import Fraction
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time

from . import arena_capture, dual_accounting as dual, protocol_labels

ROOT = Path(__file__).resolve().parents[1]
CASES = {
    'euler_recovery': ('0xb66cd966670d962c227b3eaba30a872dbfb995db',
                       '0x298bde3f9e53f7a5d870f7f5d56ee2f5e41fa25e6eb5e74611ac97025405db55',
                       16818102, 16980000),
    'ronin_full': (arena_capture.rc.RONIN_EXPLOITER,
                   '0xc28fad5e8d5e0ce6a2eaf67b6687be5d58113e16be590824d6cfa1a94467d0b7',
                   14442835, 14900000),
    'bybit_10d': ('0x47666fab8bd0ac7003bce3f5c3585383f09486e2',
                  '0xb61413c495fdad6114a7aa863a00b2e3c28945979a10885b12b30316ea9f072c',
                  21895251, 21967251),
}


def save(path, value):
    tmp = path.with_suffix('.new')
    tmp.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    tmp.replace(path)


def private(path, source=None):
    p = path.resolve()
    if (p in ROOT.parents or p.is_relative_to(ROOT)
            or any((q / '.git').exists() for q in (p, *p.parents))
            or source and (p.is_relative_to(source) or source.is_relative_to(p))):
        raise ValueError
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    if p.stat().st_mode & 0o077 or any(f.is_symlink() for f in p.rglob('*')):
        raise ValueError
    return p


def verify(data, report):
    if (not arena_capture.rc.verify_slice_pin(data) or not dual.verify_report_pin(report)
            or report['sliceSha256'] != data['sliceSha256'] or not report['conserved']):
        raise ValueError
    principal = Fraction(report['seedPrincipalRaw'])
    if principal <= 0 or principal != Fraction(data['seedTotalsByAsset']['ETH']):
        raise ValueError
    metrics = {}
    for name in ('fifo', 'haircut'):
        row = report['methods'][name]
        gaps = {k: v['totalRaw'] for k, v in row['coverageGaps'].items()}
        terminal = Fraction(row['labeledTerminalTotalRaw'])
        if sum(Fraction(t['amountRaw']) for t in row['terminals']) != terminal:
            raise ValueError
        if not set(dual.GAP_BUCKETS).issubset(gaps):
            raise ValueError
        for gap in row['coverageGaps'].values():
            if 'accounts' in gap and sum(Fraction(v['amountRaw']) for v in gap['accounts']) != Fraction(gap['totalRaw']):
                raise ValueError
        amounts = list(map(Fraction, gaps.values()))
        if (not row['conserved'] or min([terminal, *amounts]) < 0
                or terminal + sum(amounts) != principal
                or terminal / principal != Fraction(row['labeledTerminalShare'])):
            raise ValueError
        categories = {}
        for t in row['terminals']:
            key = t['category']
            categories[key] = categories.get(key, Fraction()) + Fraction(t['amountRaw'])
        metrics[name] = dict(share=row['labeledTerminalShare'], gaps=gaps,
                             terminalRaw=str(terminal), categories={k: str(v) for k, v in categories.items()})
    return metrics


def child(module, args):
    return subprocess.run([sys.executable, '-B', '-S', '-m', module, *map(str, args)],
                          cwd=ROOT, capture_output=True, timeout=5400)


def investigate(a, p, manifest):
    addr, tx, start, end = CASES[a.case]
    source = a.source
    if source == 'auto':
        source = 'alchemy' if os.environ.get('ALCHEMY_API_KEY') else 'routescan'
    cache = p / source
    out = p / 'slice.json'
    manifest.update(case=a.case, source=source, fromBlock=start, cutoffBlock=end,
                    maxAddresses=a.max_addresses, scope='Ethereum native ETH only',
                    resume=shlex.join(['python3', '-B', '-S', '-m', 'tracer.autopilot',
                                      'investigate', '--case', a.case, '--source', source,
                                      '--max-addresses', str(a.max_addresses), '--work-dir', str(p)]))
    save(p / 'manifest.json', manifest)
    labels = protocol_labels.build_independent_protocol_labels(
        include_protocol_returns=a.case == 'euler_recovery')
    dual.validate_terminal_labels(labels)
    if not labels or any(not v['source'].startswith('https://') for v in labels.values()):
        raise ValueError
    args = ['--source', source, '--incident', a.case, '--seed-address', addr,
            '--seed-tx', tx, '--seed-block', start, '--window', 'extended', '--end-block', end,
            '--actions', 'txlist,txlistinternal', '--max-addresses', a.max_addresses,
            '--workers', 1, '--index-retries', 1, '--checkpoint-dir', cache, '--out', out,
            '--stop-addresses', ','.join(labels)]
    if source == 'alchemy':
        workers = int(os.getenv('ARENA_WORKERS', '1'))
        if not 1 <= workers <= 16:
            raise ValueError
        args[args.index('--workers') + 1] = workers
        args.extend(['--index-budget', int(os.getenv('ARENA_METHOD_LIMIT', '9500'))])
    run = child('tracer.arena_capture', args)
    if run.returncode:
        return 'provider_blocked' if b'Ethereum archive unavailable' in run.stderr else 'error'
    summary = json.loads(run.stdout)
    data = json.loads(out.read_text())
    if (not arena_capture.rc.verify_slice_pin(data) or data['chainId'] != 1
            or data['seedAddress'] != addr or data['incident'] != a.case
            or summary['sliceSha256'] != data['sliceSha256'] or data['fromBlock'] != start
            or data['cutoffBlock'] != end or data['seedTx'] != tx):
        raise ValueError
    stats = data['crawlStats']
    manifest.update(sliceSha256=data['sliceSha256'], crawlStats=stats,
                    usage=summary.get('usage', {}), cachedReads=summary['cachedReads'], httpAttempts=summary['httpAttempts'],
                    providerStops=summary['providerStops'], missingReads=len(data['unservedAccounts']))
    if not data['seedTransfers'] or not data['seedVerification'][tx]['receiptOk']:
        return 'provider_blocked' if data['unservedAccounts'] else 'error'
    report = dual.trace_dual(data, labels, asset='ETH', haircut_mode='scaled')
    metrics = verify(data, report)
    path = p / 'report.json'
    save(path, report)
    manifest.update(metrics=metrics, reportSha256=report['reportSha256'],
                    reportPath=str(path), principal=report['seedPrincipalRaw'], conserved=True)
    if (data['unservedAccounts'] or data['unexpandedAccounts'] or data['depthStops']
            or data['unverifiedStops'] or summary['providerStops']
            or stats['addressesStoppedHighActivity'] or stats['positionsUnresolved']
            or stats['executionConflicts'] or stats['positionConflicts']
            or stats['transactionsMissingIndex'] or stats['eventsWithoutLogOrTraceId']):
        return 'partial_resumable'
    return 'complete'


def compiler_metadata(source, report):
    fallback = dict(engine='regex', diagnostic='solc unavailable')
    compiler = shutil.which('solc')
    if not compiler:
        return fallback
    executable = Path(compiler).resolve()
    if executable.is_relative_to(source) or executable.is_relative_to(ROOT):
        return dict(engine='regex', diagnostic='project compiler rejected')
    inputs = {}
    for item in report['files_scanned']:
        if item['path'].endswith('.sol'):
            path = source / item['path']
            if not path.resolve().is_relative_to(source) or path.is_symlink():
                raise ValueError
            inputs[item['path']] = dict(content=path.read_text())
    if not inputs:
        return dict(engine='regex', diagnostic='no Solidity inputs')
    payload = dict(language='Solidity', sources=inputs,
                   settings={'outputSelection': {'*': {'': ['ast']}}})
    try:
        proc = subprocess.run([str(executable), '--standard-json', '--no-import-callback'],
                              input=json.dumps(payload), text=True, timeout=30, cwd='/',
                              capture_output=True, env={}, check=True)
        output = json.loads(proc.stdout)
        if any(e['severity'] == 'error' for e in output.get('errors', [])):
            raise ValueError
        kinds = Counter(node['contractKind'] for path in inputs
                        for node in output['sources'][path]['ast']['nodes']
                        if node['nodeType'] == 'ContractDefinition')
        return dict(engine='regex', metadata='solc AST', classes=dict(kinds))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        return dict(engine='regex', diagnostic='solc metadata unavailable')


def review(a):
    from scanner import verify_report_pin
    target = a.authorized_owner_source
    if not target.is_dir() or target.is_symlink():
        raise ValueError
    source = target.resolve()
    p = private(a.work_dir, source)
    path = p / 'review.json'
    draft = p / 'draft.md'
    run = child('scanner.cli', [source, '--out', path, '--sarif', p / 'review.sarif',
                                '--advisory', draft])
    if run.returncode:
        raise ValueError
    report = json.loads(path.read_text())
    if not verify_report_pin(report):
        raise ValueError
    save(p / 'metadata.json', compiler_metadata(source, report))
    with draft.open('a') as f:
        f.write('\n## Defensive checklist\n\n- [ ] Confirm each finding with the owner.\n'
                '- [ ] Review access checks and assumptions against the specification.\n'
                '- [ ] Add regression tests and verify fixes locally before private handoff.\n')
    print(json.dumps(dict(privateDisclosureRequired=True, reportSha256=report['report_sha256'],
                          severities=report['summary']['by_severity'],
                          files=report['summary']['files_scanned'])))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser()
    modes = parser.add_subparsers(dest='mode', required=True)
    inv = modes.add_parser('investigate')
    inv.add_argument('--case', choices=CASES, required=True)
    inv.add_argument('--source', choices=['auto', 'alchemy', 'routescan'], default='auto')
    inv.add_argument('--max-addresses', type=int, default=20)
    rev = modes.add_parser('review-repo')
    rev.add_argument('--authorized-owner-source', type=Path, required=True)
    for mode in (inv, rev):
        mode.add_argument('--work-dir', type=Path, required=True)
    a = parser.parse_args(argv)
    started = time.monotonic()
    manifest = dict(version='autopilot-manifest/1', status='error')
    old = os.umask(0o077)
    try:
        if a.mode == 'review-repo':
            return review(a)
        if not 1 <= a.max_addresses <= 5000:
            raise ValueError
        p = private(a.work_dir)
        if (p / 'manifest.json').exists():
            prior = json.loads((p / 'manifest.json').read_text())
            if prior.get('case') != a.case or a.source not in ('auto', prior.get('source')):
                raise ValueError
            if a.source == 'auto':
                a.source = prior['source']
        try:
            manifest['status'] = investigate(a, p, manifest)
        except Exception:
            manifest['status'] = 'error'
        manifest['seconds'] = round(time.monotonic() - started, 2)
        save(p / 'manifest.json', manifest)
        print(json.dumps(manifest, sort_keys=True))
        return {'complete': 0, 'error': 1}.get(manifest['status'], 2)
    except Exception:
        print('{"status":"error"}')
        return 1
    finally:
        os.umask(old)


if __name__ == '__main__':
    raise SystemExit(main())
