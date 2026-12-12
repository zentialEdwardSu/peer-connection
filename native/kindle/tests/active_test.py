import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

root = Path(sys.argv[1]).resolve()
library = root / "mock.so"
marker = root / "events"
sha256 = hashlib.sha256(library.read_bytes()).hexdigest()
register_mode = "ble-register-check"
service = "b6e4f100-77b7-4d35-9f52-3b4be45c3010"
service_hex = "10305ce44b3b529f354db77700f1e4b6"
control_hex = "10305ce44b3b529f354db77710f1e4b6"
cccd_hex = "2902" + "00" * 14
cccd_expanded_hex = "fb349b5f800000800010000002290000"
service_rfc_hex = service.replace("-", "")
control_rfc_hex = "b6e4f11077b74d359f523b4be45c3010"
cccd_rfc_hex = "0000290200001000800000805f9b34fb"
address = "A1:A2:A3:A4:A5:A6"


def trace():
    return marker.read_text().splitlines() if marker.exists() else []


def environment(mode, scenario, mtu=23, write="resp"):
    marker.unlink(missing_ok=True)
    env = {key: value for key, value in os.environ.items()
           if not key.startswith("MOCK_ACE_")}
    env.update(MOCK_ACE_TEST_MODE=mode, MOCK_ACE_SCENARIO=scenario,
               MOCK_ACE_MARKER=str(marker), MOCK_ACE_MTU=str(mtu), MOCK_ACE_WRITE=write)
    return env


def run(mode, scenario, options=(), *, error=None, interrupt_at=None, mtu=23, write="resp",
        variant="mock", opens_session=True, interrupt_delay=0):
    selected_library = root / f"{variant}.so"
    command = [root / variant, "--mode", mode, "--lib", selected_library, *options]
    with subprocess.Popen(command, env=environment(mode, scenario, mtu, write),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        try:
            if interrupt_at:
                deadline = time.monotonic() + 3
                while interrupt_at not in trace():
                    assert proc.poll() is None and time.monotonic() < deadline, trace()
                    time.sleep(0.005)
                if interrupt_delay:
                    time.sleep(interrupt_delay)
                proc.send_signal(signal.SIGTERM)
            stdout, stderr = proc.communicate(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
    assert stderr == "" and len(stdout.splitlines()) == 1, (scenario, stdout, stderr, trace())
    result = json.loads(stdout)
    assert proc.returncode == (0 if error is None else 1), (scenario, result, trace())
    assert result["mode"] == mode and result["status"] == ("ok" if error is None else "error"), result
    if error is None:
        assert result["error"] is None, result
    else:
        assert error.lower() in result["error"].lower(), result
    assert result["required_symbols"] == result["resolved_symbols"] == 21, result
    digest = hashlib.sha256(selected_library.read_bytes()).hexdigest()
    assert result["library_path"] == str(selected_library) and result["sha256"] == digest, result
    assert result["session_opened"] is result["close_attempted"] is opens_session, result
    assert result["close_status"] == (0 if opens_session else None), result
    assert result["vmhwm_kib"] >= result["vmrss_kib"] > 0 and result["elapsed_ms"] >= 0, result
    assert trace().count("open") == trace().count("close") == int(opens_session), trace()
    assert trace()[-1] == "unloaded", trace()
    details = []
    if variant != "mock":
        details.append(f"{variant} library")
    if "--discover" in options:
        details.append(f"--discover {options[options.index('--discover') + 1]}")
    if interrupt_at:
        details.append("SIGTERM")
    suffix = f" ({', '.join(details)})" if details else ""
    print(f"{mode}: {scenario}{suffix}")
    return result


open_radio = ["loaded", "open", "radio"]
registered = ["ble-register", "ble-callback"]
normal_finish = ["radio", "close", "unloaded"]
ble_finish = ["ble-deregister", *normal_finish]

for scenario, optional in (("normal", ()), ("delayed", ("--hold-ms", "75"))):
    result = run(register_mode, scenario, optional)
    assert result["register_attempted"] and result["register_accepted"] and result["register_confirmed"], result
    assert result["register_status"] == result["register_callback_status"] == 0, result
    assert result["register_callback_count"] == 1, result
    assert result["register_callback_before_return"] is (scenario == "normal"), result
    assert result["deregister_attempted"] and result["deregister_status"] == 0, result
    assert result["register_callback_wait_ms"] >= (40 if scenario == "delayed" else 0), result
    assert result["radio_state_before"] == result["radio_state_after"] == 1, result
    assert trace() == [*open_radio, *registered, *ble_finish], trace()

for scenario, error, callbacks, accepted, callback_status in (
    ("sync-fail", "aceBT_bleRegister failed", 0, False, None),
    ("inline-sync-fail", "aceBT_bleRegister failed", 1, False, 0),
    ("async-fail", "callback reported failure", 1, True, -4),
    ("missing", "timed out", 0, True, None),
    ("duplicate", "duplicate", 2, True, 0),
    ("conflict", "duplicate", 2, True, 0),
):
    result = run(register_mode, scenario, error=error)
    assert result["register_callback_count"] == callbacks, result
    assert result["register_callback_status"] == callback_status, result
    assert result["register_accepted"] is accepted and not result["register_confirmed"], result
    assert result["deregister_attempted"] is accepted, result
    finish = ble_finish if accepted else normal_finish
    assert trace() == [*open_radio, "ble-register", *(["ble-callback"] * callbacks), *finish], trace()

result = run(register_mode, "deregister-fail", error="aceBT_bleDeRegister failed")
assert result["deregister_attempted"] and result["deregister_status"] == -7, result
assert trace() == [*open_radio, *registered, *ble_finish], trace()

result = run(register_mode, "server-down", ("--hold-ms", "5000"), error="server")
assert result["server_down_seen"] and trace() == [
    *open_radio, *registered, "server-down", "ble-deregister", "close", "unloaded"
], (result, trace())

result = run(register_mode, "radio-off", error="radio")
assert result["radio_state_before"] == 0 and not result["register_attempted"], result
assert "ble-register" not in trace(), trace()
result = run(register_mode, "radio-changed", error="radio")
assert result["radio_state_before"] == 1 and result["radio_state_after"] == 0, result
assert trace() == [*open_radio, *registered, *ble_finish], trace()

for scenario, stage in (("late-cleanup", "ble-register"), ("normal", "ble-callback")):
    result = run(register_mode, scenario, ("--hold-ms", "5000"), error="cancel",
                 interrupt_at=stage)
    assert result["cancelled"] and result["deregister_attempted"], result
    if scenario == "late-cleanup":
        assert not result["register_confirmed"], result
        assert trace().index("ble-callback") > trace().index("ble-deregister"), trace()
    else:
        assert result["register_confirmed"], result

command = [root / "mock", "--mode", register_mode, "--lib", library]
proc = subprocess.run(["timeout", "-k", "0.2s", "1s", *command],
                      env=environment(register_mode, "hang"), capture_output=True, timeout=4)
assert proc.returncode in (-signal.SIGKILL, 128 + signal.SIGKILL), proc
assert proc.stdout == b"" and trace() == [*open_radio, "ble-register"], (proc, trace())
print(f"{register_mode}: hung vendor call killed by external watchdog")


scan_mode = "scan"
scan_events = ["scan-start", "scan-stop"]
beacon_events = ["beacon-register", *scan_events, "beacon-deregister"]

result = run(scan_mode, "normal", ("--duration-ms", "100"))
assert trace() == [*open_radio, *registered, *beacon_events, *ble_finish], trace()
assert result["scan_start_confirmed"] and result["scan_stop_confirmed"], result
assert result["scan_callback_count"] == 5 and result["malformed_count"] == 1, result
assert result["dedup_count"] == result["ignored_handle_count"] == 1, result
assert result["scan_collect_ms"] >= 90, result
assert {candidate["bdaddr"] for candidate in result["candidates"]} == {
    address, "B1:B2:B3:B4:B5:B6"
}, result

result = run(scan_mode, "normal", ("--duration-ms", "2000", "--target-uuid", service,
                                    "--stop-on-match"))
assert result["matched_target"] and result["scan_collect_ms"] < 1000, result
assert len(result["candidates"]) == 1, result
candidate, = result["candidates"]
assert candidate["bdaddr"] == address and candidate["rssi"] == -51, candidate
assert candidate["addr_type"] == 1 and candidate["matched_target"], candidate
assert candidate["seen_count"] == 2 and candidate["first_seen_ms"] >= 0, candidate
assert candidate["service_data_hex"] == "cafe01" and service in candidate["uuids"], candidate
assert trace() == [*open_radio, *registered, *beacon_events, *ble_finish], trace()

result = run(scan_mode, "scan-cap", ("--duration-ms", "2000", "--target-uuid", service,
                                      "--stop-on-match"))
assert result["candidate_overflow_count"] > 0 and result["scan_queue_dropped"] == 0, result
assert result["matched_target"] and [item["bdaddr"] for item in result["candidates"]] == [address], result
assert trace() == [*open_radio, *registered, *beacon_events, *ble_finish], trace()

result = run(scan_mode, "scan-other", ("--duration-ms", "100", "--target-uuid", service))
assert not result["matched_target"] and result["candidates"] == [], result
result = run(scan_mode, "scan-overflow", ("--duration-ms", "100"), error="overflow")
assert result["scan_queue_dropped"] > 0 and result["scan_stop_confirmed"], result
assert trace() == [*open_radio, *registered, *beacon_events, *ble_finish], trace()
result = run(scan_mode, "scan-stop-fail", ("--duration-ms", "100"), error="stopBeaconScan")
assert result["scan_stop_attempted"] and not result["scan_stop_confirmed"], result
assert trace() == [*open_radio, *registered, *beacon_events, *ble_finish], trace()
result = run(scan_mode, "normal", ("--duration-ms", "5000"), error="cancel", interrupt_at="scan-start")
assert result["cancelled"] and result["scan_stop_confirmed"], result
assert trace() == [*open_radio, *registered, *beacon_events, *ble_finish], trace()

gatt_mode = "gatt-echo"
connected = 0
disconnected = 3
direct = ("--skip-scan", "--target-bdaddr", address)
fixed = ("--mtu", "23")
gatt_prefix = [*open_radio, *registered, "gatt-register"]
gatt_finish = ["gatt-deregister", *ble_finish]
db_events = ["discover", "get-service", "clone-service"]
all_events = ["discover-all", *db_events[1:]]
fixed_setup = ["connect", *db_events, "get-mtu", "subscribe"]
disconnect = ["disconnect", "cleanup-service"]
unsubscribe = ["unsubscribe", *disconnect]
exchange_events = [*(["write"] * 15), "echo", "ack", *unsubscribe]


def gatt_trace(events, scanned=False):
    prefix = gatt_prefix if not scanned else [*open_radio, *registered, "beacon-register", "gatt-register"]
    finish = gatt_finish if not scanned else ["gatt-deregister", "beacon-deregister", *ble_finish]
    assert trace() == [*prefix, *events, *finish], trace()


def check_uuid(item, raw_hex, kind):
    assert item["uuid_hex"] == raw_hex and item["type"] == kind, item


def check_db_timing(round_result):
    for phase in ("discover_svc", "get_db"):
        assert 0 <= round_result[phase + "_call_ms"] <= round_result[phase + "_ms"], round_result


def check_connection(round_result, *, attempts=1, callback=(0, connected), first_error=(None, None)):
    assert round_result["connect_attempts"] == attempts, round_result
    assert round_result["connect_retry_count"] == max(0, attempts - 1), round_result
    assert (round_result["connect_callback_status"],
            round_result["connect_callback_state"]) == callback, round_result
    assert (round_result["first_connect_error_status"],
            round_result["first_connect_error_state"]) == first_error, round_result


def check_mtu(round_result, *, request=None, callback=None, get=None):
    assert round_result["mtu_requested"] is (request is not None), round_result
    assert round_result["mtu_request_status"] == request, round_result
    assert round_result["mtu_callback_received"] is (callback is not None), round_result
    assert (round_result["mtu_callback_status"], round_result["mtu_callback_value"]) == (
        callback if callback is not None else (None, None)), round_result
    assert (round_result["get_mtu_status"], round_result["get_mtu_value"]) == (
        get if get is not None else (None, None)), round_result


def check_conn_param(round_result, *, status=0, callback=0):
    assert round_result["conn_param_attempted"] is (status is not None), round_result
    assert round_result["conn_param_status"] == status, round_result
    assert round_result["conn_param_callback_received"] is (callback is not None), round_result
    assert round_result["conn_param_callback_status"] == callback, round_result
    assert round_result["conn_param_ms"] >= 0, round_result
    if status is None:
        assert round_result["conn_param_ms"] == 0, round_result


def check_unsubscribe(round_result, *, status=None, callback=None, error=None):
    assert round_result["unsubscribe_attempted"] is (status is not None), round_result
    assert round_result["unsubscribe_status"] == status, round_result
    assert round_result["unsubscribe_callback_received"] is (callback is not None), round_result
    assert round_result["unsubscribe_callback_status"] == callback, round_result
    if error is None:
        assert round_result["unsubscribe_error"] is None, round_result
    else:
        assert error.lower() in round_result["unsubscribe_error"].lower(), round_result
    assert round_result["unsubscribe_ms"] >= 0, round_result
    if status is None:
        assert round_result["unsubscribe_ms"] == 0, round_result


def check_database(round_result, *, inline=False, cccd=(cccd_hex, 0), service_count=1):
    check_db_timing(round_result)
    assert round_result["db_reject_reason"] is None, round_result
    db = round_result["db_summary"]
    assert db["count"] == service_count and len(db["services"]) == min(service_count, 16), db
    assert db["first_service"] == db["services"][0], db
    if service_count == 1:
        assert db["first_service"] == db["matched_service"], db
    check_uuid(db["matched_service"], service_hex, 2)
    assert db["matched_service"]["no_chars"] == 2 and db["matched_service"]["no_included"] == 0, db
    check_uuid(db["first_char"], "2a00" + "00" * 14, 0)
    check_uuid(db["matched_char"], control_hex, 2)
    assert db["matched_char"]["is_notify"] == 1, db
    assert db["matched_char"]["has_inline_desc"] == int(inline), db
    assert db["matched_char"]["no_descriptors"] == (0 if inline else 2), db
    assert db["offending_desc"] is None, db
    if inline:
        check_uuid(db["matched_char"]["inline_desc"], *cccd)
        assert db["first_desc"] is None, db
    else:
        check_uuid(db["matched_char"]["inline_desc"], "00" * 16, 0)
        check_uuid(db["first_desc"], "2901" + "00" * 14, 0)
        assert db["first_desc"]["is_notify"] == 0, db
        check_uuid(db["matched_desc"], *cccd)
        assert db["matched_desc"]["is_notify"] == 1, db


def check_gatt(result, *, rounds, mtu, counts, inline=False, cccd=(cccd_hex, 0),
               discover="uuid", service_count=1):
    assert result["requested_rounds"] == result["attempted_rounds"] == result["successful_rounds"] == rounds, result
    assert len(result["rounds"]) == rounds, result
    for iteration, round_result in enumerate(result["rounds"], 1):
        assert round_result["round"] == iteration and round_result["passed"], round_result
        assert round_result["error"] is None and round_result["cleanup_error"] is None, round_result
        assert round_result["bdaddr"] == address and round_result["negotiated_mtu"] == mtu, round_result
        assert round_result["software_mtu"] == mtu, round_result
        assert tuple(round_result[name + "_fragments"] for name in ("challenge", "echo", "ack")) == counts
        assert round_result["discover_mode"] == discover, round_result
        assert not round_result["skip_discover"], round_result
        cold_phases = ("scan", "connect", "conn_param", "discover", "mtu", "subscribe")
        assert round_result["cold_start_ms"] + 0.01 >= sum(
            round_result[phase + "_ms"] for phase in cold_phases), round_result
        check_database(round_result, inline=inline, cccd=cccd, service_count=service_count)
        for field in ("scan_ms", "connect_ms", "mtu_ms", "discover_ms", "subscribe_ms", "echo_ms", "disconnect_ms"):
            assert round_result[field] >= 0, round_result


result = run(gatt_mode, "normal", (*fixed, "--rounds", "3"))
check_gatt(result, rounds=3, mtu=23, counts=(15, 15, 1))
assert result["round_delay_ms"] == 1500 and result["elapsed_ms"] >= 2900, result
for round_result in result["rounds"]:
    check_connection(round_result)
    check_conn_param(round_result)
    check_mtu(round_result, get=(0, 23))
    check_unsubscribe(round_result, status=0, callback=0)
round_events = [*scan_events, *fixed_setup, *exchange_events]
gatt_trace(round_events * 3, scanned=True)

for scenario, options, status, callback in (
    ("conn-param-default", (), 0, 0),
    ("conn-param-fast", ("--conn-param", "fast"), 0, 0),
    ("conn-param-balanced", ("--conn-param", "balanced"), 0, 0),
    ("conn-param-off", ("--conn-param", "off"), None, None),
    ("conn-param-sync-fail", ("--conn-param", "fast"), -11, None),
    ("conn-param-callback-fail", (), 0, -4),
    ("conn-param-missing", (), 0, None),
    ("conn-param-late-return", (), 0, None),
):
    result = run(gatt_mode, scenario, (*direct, *fixed, *options))
    check_gatt(result, rounds=1, mtu=23, counts=(15, 15, 1))
    round_result, = result["rounds"]
    check_conn_param(round_result, status=status, callback=callback)
    if scenario == "conn-param-missing":
        assert 19 <= round_result["conn_param_ms"] < 150, round_result
    if scenario == "conn-param-late-return":
        assert round_result["conn_param_ms"] >= 45, round_result
    param_events = ["conn-param"] if status is not None else []
    gatt_trace(["connect", *param_events, *fixed_setup[1:], *exchange_events])

for variant, error in (
    ("priority-missing", "missing symbol aceBt_bleSetConnParam"),
    ("priority-data", "symbol aceBt_bleSetConnParam is not an ELF function"),
):
    run(gatt_mode, "conn-param-off", (*direct, *fixed, "--conn-param", "off"),
        variant=variant, error=error, opens_session=False)
    assert trace() == ["loaded", "unloaded"], trace()

result = run(gatt_mode, "conn-param-cancel", (*direct, *fixed), error="cancel",
             interrupt_at="conn-param")
check_conn_param(result["rounds"][0], callback=None)
gatt_trace(["connect", "conn-param", "disconnect"])

for scenario, error in (("normal", None), ("missing-service", "unsupported bootstrap service")):
    result = run(gatt_mode, scenario, (*direct, "--skip-discover"), error=error)
    round_result, = result["rounds"]
    assert round_result["discover_mode"] == "cache-only" and round_result["skip_discover"], round_result
    assert round_result["discover_svc_ms"] == round_result["discover_svc_call_ms"] == 0, round_result
    assert round_result["cold_start_ms"] == round_result["subscribe_ms"] == 0, round_result
    assert round_result["challenge_fragments"] == round_result["ack_fragments"] == 0, round_result
    if error is None:
        check_database(round_result)
    gatt_trace(["connect", "get-service", "disconnect"])

result = run(gatt_mode, "connect-retry-success", (*fixed, "--rounds", "2", "--round-delay-ms", "0"))
check_gatt(result, rounds=2, mtu=23, counts=(15, 15, 1))
first, second = result["rounds"]
check_connection(first, attempts=2, first_error=(0, disconnected))
check_connection(second)
assert first["connect_ms"] >= 190, first
gatt_trace([*scan_events, "connect", "connect-failure", *fixed_setup, *exchange_events,
            *round_events], scanned=True)

result = run(gatt_mode, "connect-retry-stale", (*direct, *fixed))
check_gatt(result, rounds=1, mtu=23, counts=(15, 15, 1))
check_connection(result["rounds"][0], attempts=2, first_error=(0, disconnected))
gatt_trace(["connect", "connect-failure", "queued-connect-failure", "delayed-connect-failure",
            *fixed_setup, *exchange_events])

result = run(gatt_mode, "connect-retry-success", (*direct, *fixed), error="cancel",
             interrupt_at="connect-failure", interrupt_delay=0.04)
round_result, = result["rounds"]
assert result["cancelled"] and not round_result["passed"], result
assert round_result["connect_ms"] < 190, round_result
check_connection(round_result, callback=(0, disconnected), first_error=(0, disconnected))
gatt_trace(["connect", "connect-failure"])

for discover, events in (("uuid", db_events), ("all", all_events)):
    result = run(gatt_mode, "discover-async-delay", (*direct, *fixed, "--discover", discover))
    check_gatt(result, rounds=1, mtu=23, counts=(15, 15, 1), discover=discover)
    gatt_trace(["connect", *events, "get-mtu", "subscribe", *exchange_events])

result = run(gatt_mode, "discover-fail", (*direct, *fixed, "--discover", "all"),
             error="aceBT_bleDiscoverAllServices failed")
round_result, = result["rounds"]
assert round_result["discover_mode"] == "all" and round_result["db_summary"] is None, round_result
assert round_result["get_db_ms"] == round_result["get_db_call_ms"] == 0, round_result
check_mtu(round_result)
check_unsubscribe(round_result)
gatt_trace(["connect", "discover-all", "disconnect"])

for variant, error in (
    ("missing", "missing symbol aceBT_bleDiscoverAllServices"),
    ("data", "symbol aceBT_bleDiscoverAllServices is not an ELF function"),
    ("dependency", "symbol aceBT_bleDiscoverAllServices does not belong to selected library"),
):
    for options in ((), ("--discover", "uuid")):
        result = run(gatt_mode, "normal", (*direct, *fixed, *options), variant=variant)
        check_gatt(result, rounds=1, mtu=23, counts=(15, 15, 1))
        gatt_trace([*fixed_setup, *exchange_events])
    result = run(gatt_mode, "normal", (*direct, *fixed, "--discover", "all"),
                 variant=variant, opens_session=False, error=error)
    assert trace() == ["loaded", "unloaded"], trace()

ordinary_services = ("1800", "1801", "180a", "180f", "1812", "1816", "fff0")
result = run(gatt_mode, "db-seven-services", (*direct, *fixed, "--discover", "all"),
             error="unsupported bootstrap service")
round_result, = result["rounds"]
assert round_result["db_reject_reason"] == "service_missing", round_result
assert round_result["discover_mode"] == "all", round_result
db = round_result["db_summary"]
assert db["count"] == len(db["services"]) == 7 and db["matched_service"] is None, db
assert db["first_service"] == db["services"][0], db
for entry, uuid in zip(db["services"], ordinary_services):
    check_uuid(entry, uuid + "00" * 14, 0)
    assert entry["no_chars"] == entry["no_included"] == 0, entry
gatt_trace(["connect", *all_events[:2], "disconnect"])

result = run(gatt_mode, "db-target-after-summary", (*direct, *fixed, "--discover", "all"))
check_gatt(result, rounds=1, mtu=23, counts=(15, 15, 1), discover="all", service_count=17)
db = result["rounds"][0]["db_summary"]
assert db["matched_service"] not in db["services"], db
for entry, uuid in zip(db["services"], (*ordinary_services, *(f"{0xff00 + i:04x}" for i in range(7, 16)))):
    check_uuid(entry, uuid + "00" * 14, 0)
gatt_trace(["connect", *all_events, "get-mtu", "subscribe", *exchange_events])

for mtu, write, scenario in ((247, "resp", "inline-db"), (517, "no-resp", "normal"),
                             (247, "resp", "early-echo"), (247, "resp", "mtu-fallback"),
                             (247, "resp", "mtu-callback-fail")):
    result = run(gatt_mode, scenario, (*direct, "--mtu", "negotiated",
                 "--request-mtu", str(mtu), "--rounds", "2", "--write-type", write,
                 "--round-delay-ms", "0"),
                 mtu=mtu, write=write)
    check_gatt(result, rounds=2, mtu=mtu, counts=(1, 1, 1), inline=scenario == "inline-db")
    assert result["round_delay_ms"] == 0, result
    for round_result in result["rounds"]:
        if scenario == "mtu-fallback":
            check_mtu(round_result, request=-4, get=(0, mtu))
        elif scenario == "mtu-callback-fail":
            check_mtu(round_result, request=0, callback=(-4, 23), get=(0, mtu))
        else:
            check_mtu(round_result, request=0, callback=(0, mtu))
        check_unsubscribe(round_result, status=0, callback=0)
    mtu_events = ["request-mtu"]
    if scenario in ("mtu-fallback", "mtu-callback-fail"):
        mtu_events.append("get-mtu")
    gatt_trace(["connect", *db_events, *mtu_events, "subscribe", "write", "echo", "ack", *unsubscribe] * 2)


result = run(gatt_mode, "mtu-get-fail", (*direct, *fixed))
check_gatt(result, rounds=1, mtu=23, counts=(15, 15, 1))
check_mtu(result["rounds"][0], get=(-11, None))
gatt_trace([*fixed_setup, *exchange_events])

result = run(gatt_mode, "mtu-late", (*direct, "--request-mtu", "247"), mtu=247)
check_gatt(result, rounds=1, mtu=247, counts=(1, 1, 1))
round_result, = result["rounds"]
check_mtu(round_result, request=0, callback=(0, 247))
assert round_result["mtu_ms"] >= 1100, round_result
gatt_trace(["connect", *db_events, "request-mtu", "mtu-callback", "subscribe",
            "write", "echo", "ack", *unsubscribe])

for timeout, min_wait, max_wait in ((15000, 4800, 7500), (250, 200, 2000)):
    result = run(gatt_mode, "mtu-missing", (*direct, "--request-mtu", "247",
                 "--round-timeout-ms", str(timeout)), error="MTU callback timed out", mtu=247)
    round_result, = result["rounds"]
    check_mtu(round_result, request=0)
    check_unsubscribe(round_result)
    check_database(round_result)
    assert min_wait <= round_result["mtu_ms"] <= max_wait, round_result
    assert round_result["subscribe_ms"] == 0 and not round_result["passed"], round_result
    gatt_trace(["connect", *db_events, "request-mtu", *disconnect])

result = run(gatt_mode, "mtu-missing", (*direct, "--request-mtu", "247"), error="cancel",
             interrupt_at="request-mtu", mtu=247)
round_result, = result["rounds"]
assert result["cancelled"] and not round_result["passed"], result
check_mtu(round_result, request=0)
check_unsubscribe(round_result)
gatt_trace(["connect", *db_events, "request-mtu", *disconnect])

for scenario, status, callback, error, teardown in (
    ("unsubscribe-sync-fail", -11, None, "disable failed", unsubscribe),
    ("unsubscribe-callback-fail", 0, -4, "callback reported failure", unsubscribe),
    ("unsubscribe-missing", 0, None, "timed out", unsubscribe),
    ("unsubscribe-link-lost", 0, None, "link closed", ["unsubscribe", "link-lost", "cleanup-service"]),
    ("ack-link-lost", None, None, None, ["link-lost", "cleanup-service"]),
):
    result = run(gatt_mode, scenario, (*direct, *fixed, "--round-timeout-ms", "750"))
    check_gatt(result, rounds=1, mtu=23, counts=(15, 15, 1))
    round_result, = result["rounds"]
    check_unsubscribe(round_result, status=status, callback=callback, error=error)
    if scenario == "unsubscribe-missing":
        assert 900 <= round_result["unsubscribe_ms"] <= 2500, round_result
    gatt_trace([*fixed_setup, *exchange_events[:-len(unsubscribe)], *teardown])

result = run(gatt_mode, "round-reset", (*direct, "--request-mtu", "247", "--rounds", "2",
             "--round-delay-ms", "0"), mtu=247)
check_gatt(result, rounds=2, mtu=247, counts=(1, 1, 1))
first, second = result["rounds"]
check_mtu(first, request=0, callback=(-4, 23), get=(0, 247))
check_unsubscribe(first, status=0, error="timed out")
check_mtu(second, request=0, callback=(0, 247))
check_unsubscribe(second, status=0, callback=0)
gatt_trace([event for mtu_events in (["request-mtu", "get-mtu"], ["request-mtu"])
            for event in ("connect", *db_events, *mtu_events, "subscribe", "write", "echo", "ack", *unsubscribe)])

result = run(gatt_mode, "normal", (*direct, *fixed, "--round-delay-ms", "5000"))
check_gatt(result, rounds=1, mtu=23, counts=(15, 15, 1))
assert result["round_delay_ms"] == 5000 and result["elapsed_ms"] < 4000, result
gatt_trace([*fixed_setup, *exchange_events])

result = run(gatt_mode, "normal", (*direct, *fixed, "--rounds", "2", "--round-delay-ms", "5000"),
             error="cancel", interrupt_at="cleanup-service", interrupt_delay=0.1)
assert result["round_delay_ms"] == 5000 and result["elapsed_ms"] < 4000, result
assert result["cancelled"] and result["attempted_rounds"] == result["successful_rounds"] == 1, result
assert result["rounds"][0]["passed"], result
gatt_trace([*fixed_setup, *exchange_events])


for scenario, delayed_phase, asynchronous in (
    ("discover-delay", "discover_svc", False),
    ("discover-async-delay", "discover_svc", True),
    ("db-delay", "get_db", False),
):
    result = run(gatt_mode, scenario, (*direct, *fixed))
    check_gatt(result, rounds=1, mtu=23, counts=(15, 15, 1))
    round_result, = result["rounds"]
    other = "get_db" if delayed_phase == "discover_svc" else "discover_svc"
    total = round_result[delayed_phase + "_ms"]
    call = round_result[delayed_phase + "_call_ms"]
    assert total >= 140 and total - round_result[other + "_ms"] >= 100, round_result
    if asynchronous:
        assert total - call >= 100, round_result
    else:
        assert call >= 140, round_result


for scenario, inline, cccd in (
    ("callback-uuid-order", False, (cccd_hex, 0)),
    ("db-cccd-expanded", False, (cccd_expanded_hex, 2)),
    ("db-inline-expanded", True, (cccd_expanded_hex, 2)),
    ("db-cccd-type32", False, ("00002902" + "00" * 12, 1)),
):
    result = run(gatt_mode, scenario, (*direct, *fixed))
    check_gatt(result, rounds=1, mtu=23, counts=(15, 15, 1), inline=inline, cccd=cccd)
    gatt_trace(round_events[len(scan_events):])


for scenario, timeout, error, operations, callback, first_error in (
    ("connect-fail", 250, "aceBt_bleConnect failed", ["connect"], (None, None), (None, None)),
    ("connect-inline-sync-fail", 1200, "aceBt_bleConnect failed", ["connect"],
     (-4, disconnected), (-4, disconnected)),
    ("connect-retry-sync-fail", 1200, "aceBt_bleConnect failed",
     ["connect", "connect-failure", "connect"], (None, None), (0, disconnected)),
    ("connect-async-fail", 1200, "connection callback reported failure", ["connect"] * 3,
     (-6, connected), (-4, disconnected)),
    ("connect-async-fail", 150, "connection callback reported failure", ["connect"],
     (-4, disconnected), (-4, disconnected)),
    ("connect-missing", 250, "connection callback timed out", ["connect"],
     (None, None), (None, None)),
    ("connect-late", 250, "connection callback timed out", ["connect", "late-connection", "disconnect"],
     (None, None), (None, None)),
    ("connect-retry-late", 600, "connection callback timed out",
     ["connect", "connect-failure", "connect", "late-connection", "disconnect"],
     (None, None), (0, disconnected)),
    ("connect-fail-with-handle", 1200, "connection callback reported failure", ["connect", "disconnect"],
     (-4, connected), (-4, connected)),
    ("connect-null-handle", 1200, "connection callback reported failure", ["connect"],
     (0, connected), (0, connected)),
    ("connect-retry-live", 1200, "handle during retry backoff",
     ["connect", "connect-failure", "late-connection", "disconnect"], (0, disconnected), (0, disconnected)),
    ("connect-retry-closed", 1200, "handle during retry backoff",
     ["connect", "connect-failure", "late-connection", "late-disconnection"],
     (0, disconnected), (0, disconnected)),
):
    result = run(gatt_mode, scenario, (*direct, *fixed, "--round-timeout-ms", str(timeout)), error=error)
    round_result, = result["rounds"]
    assert not round_result["passed"] and result["successful_rounds"] == 0 and round_result["error"], result
    assert round_result["db_summary"] is round_result["db_reject_reason"] is None, round_result
    assert round_result["discover_svc_ms"] == round_result["get_db_ms"] == 0, round_result
    if scenario != "connect-missing":
        assert round_result["cleanup_error"] is None, round_result
    attempts = operations.count("connect")
    check_connection(round_result, attempts=attempts, callback=callback, first_error=first_error)
    check_mtu(round_result)
    check_unsubscribe(round_result)
    if attempts == 3:
        assert round_result["connect_ms"] >= 390, round_result
    gatt_trace(operations)

result = run(gatt_mode, "connect-missing", (*direct, *fixed), error="cancel", interrupt_at="connect")
round_result, = result["rounds"]
assert result["cancelled"] and not round_result["passed"], result
check_connection(round_result, callback=(None, None))
gatt_trace(["connect"])

for scenario, error, operations in (
    ("clone-fail", "aceBT_bleCloneGattService failed", ["connect", *db_events, "disconnect"]),
    ("cccd-fail", "CCCD", [*fixed_setup, *disconnect]),
    ("write-fail", "aceBT_bleWriteCharacteristics failed", [*fixed_setup, "write", *unsubscribe]),
    ("write-async-fail", "write reported failure", [*fixed_setup, "write", *unsubscribe]),
    ("tamper", "echo did not match", [*fixed_setup, *(["write"] * 15), "echo", *unsubscribe]),
    ("wrong-order", "malformed", [*fixed_setup, *(["write"] * 15), "echo", *unsubscribe]),
    ("echo-overflow", "overflow", [*fixed_setup, *(["write"] * 15), "echo", *unsubscribe]),
    ("echo-timeout", "timed out", [*fixed_setup, *(["write"] * 15), *unsubscribe]),
    ("link-lost", "link closed", [*fixed_setup, *(["write"] * 15), "link-lost", "cleanup-service"]),
):
    result = run(gatt_mode, scenario, (*direct, *fixed, "--round-timeout-ms", "250"), error=error)
    round_result, = result["rounds"]
    assert not round_result["passed"] and result["successful_rounds"] == 0 and round_result["error"], result
    check_connection(round_result)
    check_database(round_result)
    check_mtu(round_result, get=(0, 23) if "get-mtu" in operations else None)
    if scenario == "echo-overflow":
        check_unsubscribe(round_result, status=0, error="overflow")
    elif "unsubscribe" in operations:
        check_unsubscribe(round_result, status=0, callback=0)
    else:
        check_unsubscribe(round_result)
    gatt_trace(operations)


for scenario, reason, section, expected in (
    ("missing-service", "empty_db", None, None),
    ("db-zero-count", "empty_db", None, None),
    ("db-null", "services_null", None, None),
    ("db-service-type", "service_missing", "first_service", ("type", 0)),
    ("db-service-order", "service_missing", "first_service",
     ("uuid_hex", service_rfc_hex)),
    ("db-control-type", "control_missing", "first_char", ("type", 0)),
    ("db-control-order", "control_missing", "first_char",
     ("uuid_hex", control_rfc_hex)),
    ("db-cycle", "chars_long", "matched_service", ("no_chars", 2)),
    ("db-chars-short", "chars_short", "matched_service", ("no_chars", 3)),
    ("db-chars-limit", "chars_limit", "matched_service", ("no_chars", 65535)),
    ("db-included-count", "included_count_nonzero", "matched_service", ("no_included", 1)),
    ("db-included-list", "included_list_nonempty", "matched_service", ("no_included", 0)),
    ("db-descs-short", "descriptors_short", "matched_char", ("no_descriptors", 3)),
    ("db-descs-long", "descriptors_long", "matched_char", ("no_descriptors", 1)),
    ("db-descs-limit", "descriptors_limit", "matched_char", ("no_descriptors", 255)),
    ("db-desc-notify-flag", "notify_uuid_not_cccd", "first_desc", ("is_notify", 2)),
    ("db-cccd-flag-missing", "desc_is_notify_zero", "offending_desc", ("is_notify", 0)),
    ("db-cccd-uuid", "notify_uuid_not_cccd", "offending_desc", ("uuid_hex", "2903" + "00" * 14)),
    ("db-cccd-false-expanded", "notify_cccd_type16_expanded", "offending_desc", ("type", 0)),
    ("db-cccd-expanded-order", "notify_uuid_not_cccd", "offending_desc",
     ("uuid_hex", cccd_rfc_hex)),
    ("db-inline-uuid", "inline_uuid_not_cccd", "matched_char", ("has_inline_desc", 1)),
    ("db-inline-false-expanded", "inline_cccd_type16_expanded", "matched_char", ("has_inline_desc", 1)),
    ("db-inline-expanded-order", "inline_uuid_not_cccd", "matched_char", ("has_inline_desc", 1)),
    ("db-inline-missing", "inline_cccd_missing", "matched_char", ("has_inline_desc", 0)),
):
    result = run(gatt_mode, scenario, (*direct, *fixed), error="unsupported bootstrap service")
    round_result, = result["rounds"]
    check_db_timing(round_result)
    db = round_result["db_summary"]
    assert db["count"] == (0 if reason == "empty_db" else 1), db
    assert round_result["db_reject_reason"] == reason, round_result
    if section:
        key, value = expected
        assert db[section][key] == value, db
    if reason in ("empty_db", "services_null"):
        assert db["services"] == [], db
        assert all(value is None for key, value in db.items() if key not in ("count", "services")), db
    if scenario == "db-inline-uuid":
        check_uuid(db["matched_char"]["inline_desc"], "2903" + "00" * 14, 0)
    if scenario == "db-inline-false-expanded":
        check_uuid(db["matched_char"]["inline_desc"], cccd_expanded_hex, 0)
    if scenario == "db-inline-expanded-order":
        check_uuid(db["matched_char"]["inline_desc"], cccd_rfc_hex, 2)
    if scenario == "db-cccd-false-expanded":
        assert db["offending_desc"]["uuid_hex"] == cccd_expanded_hex, db
    if scenario in ("db-service-order", "db-control-order", "db-cccd-expanded-order"):
        check_uuid(db[section], value, 2)
    gatt_trace(["connect", *db_events[:2], "disconnect"])


for scenario, stage, error, interrupt_at in (
    ("discover-fail", "discover", "aceBT_bleDiscoverPrimaryServicesByUuid failed", None),
    ("discover-missing", "discover", "service discovery callback timed out", None),
    ("db-fail", "get-service", "aceBT_bleGetServiceByUuid failed", None),
    ("db-missing", "get-service", "GATT database callback timed out", None),
    ("discover-missing", "discover", "cancel", "discover"),
    ("db-missing", "get-service", "cancel", "get-service"),
):
    result = run(gatt_mode, scenario, (*direct, *fixed, "--round-timeout-ms", "250"),
                 error=error, interrupt_at=interrupt_at)
    round_result, = result["rounds"]
    check_db_timing(round_result)
    assert round_result["db_summary"] is round_result["db_reject_reason"] is None, round_result
    assert result["cancelled"] is bool(interrupt_at), result
    if stage == "discover":
        assert round_result["get_db_ms"] == round_result["get_db_call_ms"] == 0, round_result
        gatt_trace(["connect", "discover", "disconnect"])
    else:
        gatt_trace(["connect", *db_events[:2], "disconnect"])
    phase = "discover_svc" if stage == "discover" else "get_db"
    if scenario.endswith("-fail"):
        assert round_result[phase + "_call_ms"] >= 40, round_result
    elif not interrupt_at:
        assert round_result[phase + "_ms"] >= 200, round_result

result = run(gatt_mode, "cancel-echo", (*direct, "--request-mtu", "247"), error="cancel",
             interrupt_at="write", mtu=247)
round_result, = result["rounds"]
assert result["cancelled"] and not round_result["passed"], result
check_database(round_result)
check_unsubscribe(round_result, status=0, callback=0)
assert round_result["unsubscribe_ms"] >= 100, round_result
gatt_trace(["connect", *db_events, "request-mtu", "subscribe", "write",
            "unsubscribe", "unsubscribe-callback", *disconnect])

result = run(gatt_mode, "scan-other", (*fixed, "--scan-timeout-ms", "100"), error="did not find")
assert result["rounds"][0]["bdaddr"] is None, result
check_connection(result["rounds"][0], attempts=0, callback=(None, None))
gatt_trace(scan_events, scanned=True)

result = run(gatt_mode, "scan-stop-missing", (*fixed, "--scan-timeout-ms", "100"), error="stop callback timed out")
assert result["rounds"][0]["bdaddr"] is None, result
gatt_trace(scan_events, scanned=True)

for mode, options in (
    (register_mode, ("--hold-ms", "5001")),
    (register_mode, ("--rounds", "2")),
    (register_mode, ("--discover", "all")),
    (register_mode, ("--round-delay-ms", "0")),
    (scan_mode, ("--duration-ms", "99")),
    (scan_mode, ("--duration-ms", "30001")),
    (scan_mode, ("--stop-on-match",)),
    (scan_mode, ("--target-uuid", "B6E4F1007")),
    (scan_mode, ("--discover", "uuid")),
    (scan_mode, ("--round-delay-ms", "0")),
    (gatt_mode, ("--rounds", "0")),
    (gatt_mode, ("--rounds", "31")),
    (gatt_mode, ("--request-mtu", "518")),
    (gatt_mode, ("--mtu", "247")),
    (gatt_mode, ("--skip-scan",)),
    (gatt_mode, ("--target-bdaddr", "0X:00:00:00:00:00")),
    (gatt_mode, ("--write-type", "unacknowledged")),
    (gatt_mode, ("--discover", "bogus")),
    (gatt_mode, ("--discover",)),
    (gatt_mode, ("--conn-param", "bogus")),
    (gatt_mode, ("--conn-param",)),
    (gatt_mode, ("--skip-discover", "--discover", "all")),
    (gatt_mode, ("--round-delay-ms",)),
    (gatt_mode, ("--round-delay-ms", "-1")),
    (gatt_mode, ("--round-delay-ms", "5001")),
    (gatt_mode, ("--round-delay-ms", "1ms")),
    (gatt_mode, ("--round-delay-ms", "1", "--round-delay-ms", "2")),
):
    proc = subprocess.run([root / "mock", "--mode", mode, "--lib", library, *options],
                          env=environment(mode, "normal"), capture_output=True, text=True, timeout=4)
    assert proc.returncode == 1 and proc.stdout == "" and proc.stderr.startswith("Usage: "), proc
    assert ("--round-delay-ms" in proc.stderr) is (mode == gatt_mode), proc
    assert trace() == [], trace()

for mode in (register_mode, scan_mode, gatt_mode):
    env = environment(mode, "normal")
    env.update(ACE_LOAD_CHECK_TEST_SHA256=sha256, ACE_LOAD_CHECK_SHA256=sha256)
    proc = subprocess.run([root / "production", "--mode", mode, "--lib", library],
                          env=env, capture_output=True, text=True, timeout=4)
    assert proc.returncode == 1 and proc.stderr == "" and trace() == [], (proc, trace())
    result = json.loads(proc.stdout)
    assert result["mode"] == mode and result["resolved_symbols"] == 0 and not result["session_opened"], result
    assert result["error"].startswith(("SHA-256 is outside whitelist",
                                        "cannot open trusted regular library: ")), result

print("Active ACE tests passed (registration, passive scan, GATT echo, teardown and guards)")
