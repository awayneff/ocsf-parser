# tests/test_against_golden.py

import requests

from ocsf_parser.normalizer import normalize

OCSF_API_ENDPOINT = "https://schema.ocsf.io/api/v2/validate"


def test_failed_password_is_a_valid_ocsf_log():
    log_msg = "Failed password for root from 112.95.230.3 port 45378 ssh2"
    normalized = normalize(log_msg)

    resp = requests.post(OCSF_API_ENDPOINT, json=normalized)
    assert resp.status_code == 200


def test_accepted_password_is_a_valid_ocsf_log():
    log_msg = "Accepted password for root from 112.95.230.3 port 45378 ssh2"
    normalized = normalize(log_msg)

    resp = requests.post(OCSF_API_ENDPOINT, json=normalized)
    assert resp.status_code == 200


def test_connection_closed_is_a_valid_ocsf_log():
    log_msg = "Connection closed by 112.95.230.3 [preauth]"
    normalized = normalize(log_msg)

    resp = requests.post(OCSF_API_ENDPOINT, json=normalized)
    assert resp.status_code == 200


def test_missing_identification_string_is_a_valid_ocsf_log():
    log_msg = "Did not receive identification string from 112.95.230.3"
    normalized = normalize(log_msg)

    resp = requests.post(OCSF_API_ENDPOINT, json=normalized)
    assert resp.status_code == 200


def test_disconnect_error_is_a_valid_ocsf_log():
    log_msg = (
        "error: Received disconnect from 112.95.230.3: 14: "
        "com.jcraft.jsch.JSchException: Auth fail [preauth]"
    )
    normalized = normalize(log_msg)

    resp = requests.post(OCSF_API_ENDPOINT, json=normalized)
    assert resp.status_code == 200


def test_failed_none_invalid_user_is_a_valid_ocsf_log():
    log_msg = (
        "Failed none for invalid user webmaster from 173.234.31.186 port 45378 ssh2"
    )
    normalized = normalize(log_msg)

    resp = requests.post(OCSF_API_ENDPOINT, json=normalized)
    assert resp.status_code == 200


def test_write_failed_is_a_valid_ocsf_log():
    log_msg = "fatal: Write failed: Connection reset by peer [preauth]"
    normalized = normalize(log_msg)

    resp = requests.post(OCSF_API_ENDPOINT, json=normalized)
    assert resp.status_code == 200


def test_invalid_user_auth_request_is_a_valid_ocsf_log():
    log_msg = "input_userauth_request: invalid user oracle [preauth]"
    normalized = normalize(log_msg)

    resp = requests.post(OCSF_API_ENDPOINT, json=normalized)
    assert resp.status_code == 200


def test_invalid_user_is_a_valid_ocsf_log():
    log_msg = "Invalid user webmaster from 173.234.31.186"
    normalized = normalize(log_msg)

    resp = requests.post(OCSF_API_ENDPOINT, json=normalized)
    assert resp.status_code == 200


def test_received_disconnect_is_a_valid_ocsf_log():
    log_msg = "Received disconnect from 52.80.34.196: 11: Bye Bye [preauth]"
    normalized = normalize(log_msg)

    resp = requests.post(OCSF_API_ENDPOINT, json=normalized)
    assert resp.status_code == 200


def test_reverse_mapping_failure_is_a_valid_ocsf_log():
    log_msg = (
        "reverse mapping checking getaddrinfo for foo.example.com [173.234.31.186] "
        "failed - POSSIBLE BREAK-IN ATTEMPT!"
    )
    normalized = normalize(log_msg)

    resp = requests.post(OCSF_API_ENDPOINT, json=normalized)
    assert resp.status_code == 200
