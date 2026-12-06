"""Exercise the Android listener surface check against recorded /proc tables.

The fixtures are the shape a device reports, not a live device: attribution is by
UID, so the same parsing decides for a real app and for these tables.
"""
import contextlib
import importlib.util
import io
from pathlib import Path
import socket
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('check_android_listeners', ROOT / 'tools/check_android_listeners.py')
listeners = importlib.util.module_from_spec(spec)
spec.loader.exec_module(listeners)

PACKAGE = 'com.fairuniversal.sshboss'
UID = 10123
PID = 4242
ADB_UID = 0
FIXTURE_PORT = 9000
HEADER = ('  sl  local_address rem_address   st tx_queue rx_queue tr tm->when '
          'retrnsmt   uid  timeout inode')


def row(index, local, state, uid, remote='00000000:0000'):
    return (f'{index:>4}: {local} {remote} {state} 00000000:00000000 00:00000000 '
            f'00000000 {uid:>5}        0 {40000 + index} 1 0000000000000000 100 0 0 10 0')


# What the harness sees while the smoke runs: adb reversed the fixture port, so
# adbd listens on it, and the app holds an outbound connection to it.
LIVE_TCP = '\n'.join([
    HEADER,
    row(0, '0100007F:2328', '0A', ADB_UID),                      # reversed fixture
    row(1, '0100007F:C000', '01', UID, '0100007F:2328'),         # ours, ESTABLISHED
])


# The shell user's `ps` view: the application's main process, and a helper it
# spawned under the same UID - the tree the UID attribution covers by
# construction, named in the evidence line.
PS_HEADER = '  PID  UID NAME'
PS_MAIN = f'{PID:>5} {UID:>5} {PACKAGE}'
PS_CHILD = f'{PID + 7:>5} {UID:>5} sshboss-helper'
PS_OTHER = f'   42     0 /system/bin/xyz'


def runner(tcp='', tcp6='', listing=None, processes=None):
    """A stand-in for adb that serves the tables this check reads."""
    calls = []

    def run(arguments):
        calls.append(tuple(arguments))
        if arguments[:2] == ['shell', 'cat']:
            return {'/proc/net/tcp': tcp, '/proc/net/tcp6': tcp6}[arguments[2]]
        if arguments[:2] == ['shell', 'ps']:
            return processes if processes is not None else '\n'.join([PS_HEADER, PS_OTHER, PS_MAIN, PS_CHILD]) + '\n'
        if arguments[1] == 'cmd':
            return listing if listing is not None else f'package:{PACKAGE} uid:{UID}\n'
        raise AssertionError(f'unexpected adb call: {arguments}')

    run.calls = calls
    return run


class AndroidListenerCheckTests(unittest.TestCase):
    def test_addresses_are_decoded_from_little_endian_words(self):
        self.assertEqual(listeners.decode_address('0100007F', socket.AF_INET), '127.0.0.1')
        self.assertEqual(listeners.decode_address('00000000', socket.AF_INET), '0.0.0.0')
        self.assertEqual(
            listeners.decode_address('00000000000000000000000001000000', socket.AF_INET6), '::1')
        self.assertEqual(
            listeners.decode_address('00000000000000000000000000000000', socket.AF_INET6), '::')

    def test_an_idle_app_with_only_outbound_sockets_passes(self):
        run = runner(tcp=LIVE_TCP, tcp6=HEADER)
        listeners.check(PACKAGE, run, FIXTURE_PORT)
        self.assertIn(('shell', 'cat', '/proc/net/tcp'), run.calls)
        self.assertIn(('shell', 'cat', '/proc/net/tcp6'), run.calls)

    def test_the_reversed_fixture_port_proves_the_tables_were_read(self):
        # An attribution filter that matched nothing would pass for the wrong
        # reason, so a missing control row is a failure, not a quiet pass.
        with self.assertRaisesRegex(AssertionError, 'would prove nothing'):
            listeners.check(PACKAGE, runner(tcp=HEADER, tcp6=HEADER), FIXTURE_PORT)
        # The control row has to belong to somebody else, or the app is the one
        # serving the fixture.
        ours = runner(tcp='\n'.join([HEADER, row(0, '0100007F:2328', '0A', UID)]))
        with self.assertRaisesRegex(AssertionError, r'idle .* owns TCP listeners'):
            listeners.check(PACKAGE, ours, FIXTURE_PORT)

    def test_a_loopback_listener_still_fails_an_idle_app(self):
        tcp = '\n'.join([HEADER, row(0, '0100007F:2328', '0A', ADB_UID),
                         row(1, '0100007F:13B5', '0A', UID)])
        with self.assertRaisesRegex(AssertionError, r'idle .* owns TCP listeners.*127\.0\.0\.1:5045'):
            listeners.check(PACKAGE, runner(tcp=tcp), FIXTURE_PORT)

    def test_a_routable_listener_is_named_as_routable(self):
        tcp = '\n'.join([HEADER, row(0, '0100007F:2328', '0A', ADB_UID),
                         row(1, '00000000:13B5', '0A', UID)])
        with self.assertRaisesRegex(AssertionError, r'routable address.*0\.0\.0\.0:5045'):
            listeners.check(PACKAGE, runner(tcp=tcp), FIXTURE_PORT)

    def test_ipv6_listeners_are_attributed_the_same_way(self):
        loopback = runner(tcp=HEADER, tcp6='\n'.join([
            HEADER, row(0, '00000000000000000000000001000000:13B5', '0A', UID)]))
        with self.assertRaisesRegex(AssertionError, r'idle .* owns TCP listeners.*::1:5045'):
            listeners.check(PACKAGE, loopback)
        any_address = runner(tcp=HEADER, tcp6='\n'.join([
            HEADER, row(0, '00000000000000000000000000000000:13B5', '0A', UID)]))
        with self.assertRaisesRegex(AssertionError, r'routable address.*:::5045'):
            listeners.check(PACKAGE, any_address)

    def test_the_uid_comes_from_the_package_manager(self):
        self.assertEqual(listeners.application_uid(PACKAGE, runner()), UID)
        # A package the device does not list has no UID to attribute sockets to,
        # and guessing one would silently watch somebody else's sockets.
        with self.assertRaisesRegex(AssertionError, 'reports no UID'):
            listeners.application_uid('com.example.missing',
                                      runner(listing='package:com.example.other uid:10999\n'))

    def test_a_similar_package_name_is_not_the_installed_app(self):
        # `package:com.fairuniversal.sshboss.debug uid:...` must not be read as
        # this package, or the check would watch the wrong UID's sockets.
        run = runner(listing=f'package:{PACKAGE}.debug uid:10999\n',
                     tcp='\n'.join([HEADER, row(0, '00000000:13B5', '0A', 10999)]))
        with self.assertRaisesRegex(AssertionError, 'reports no UID'):
            listeners.check(PACKAGE, run)

    def test_the_processes_holding_the_uid_are_named_in_the_line(self):
        # The UID attribution is the tree on Android: every child the
        # application spawns inherits its UID. The line names what was covered.
        run = runner(tcp=LIVE_TCP, tcp6=HEADER)
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            listeners.check(PACKAGE, run, FIXTURE_PORT)
        line = printed.getvalue()
        self.assertIn(('shell', 'ps', '-A', '-o', 'PID,UID,NAME'), run.calls)
        self.assertIn('held by 2 process(es)', line)
        self.assertIn(f'{PACKAGE}[{PID}]', line)
        self.assertIn(f'sshboss-helper[{PID + 7}]', line)
        self.assertNotIn('/system/bin/xyz', line)

    def test_a_table_showing_no_process_for_the_uid_is_refused(self):
        # The application is running when this check runs, so a table without
        # its UID proves nothing about what was attributed.
        empty = runner(tcp=LIVE_TCP, tcp6=HEADER, processes='\n'.join([PS_HEADER, PS_OTHER]) + '\n')
        with self.assertRaisesRegex(AssertionError, 'no process on the device holds uid'):
            listeners.check(PACKAGE, empty, FIXTURE_PORT)

if __name__ == '__main__':
    unittest.main()
