import requests
import json
import os
from datetime import datetime
from qpylib import qpylib, encdec
import uuid
import threading
import time
from datetime import datetime, timezone

polling_thread = None
stop_event = threading.Event()
polling_interval = 10
polling_logs = []
_polling_state_lock = threading.Lock()
_id_map_lock = threading.Lock()

config_path = os.path.join(os.path.dirname(__file__), "config.json")
id_map_path = os.path.join(os.path.dirname(__file__), "alert_id_map.json")
category_cache_path = os.path.join(os.path.dirname(__file__), "category_cache.json")
_category_cache_lock = threading.Lock()

_category_mapping_path = os.path.join(os.path.dirname(__file__), "category_mapping.json")
with open(_category_mapping_path) as _f:
    CATEGORY_MAPPING = {k: v for k, v in json.load(_f).items() if not k.startswith("_")}

with open(config_path) as f:
    config = json.load(f)

SECRET_KEYS = {"password", "receiver_password", "token"}
ENCDEC_MARKER = "__encdec__"
ENCDEC_USER = "qradar_idmefv2_polling"
ENC_PREFIX = "enc::"
REQUEST_TIMEOUT_SECONDS = 20

def _as_bool(value, default=False):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "1", "yes", "on"}:
            return True
        if normalized in {"false", "0", "no", "off"}:
            return False
    if value is None:
        return default
    return bool(value)

def _prune_none(d: dict) -> dict:
    return {k: v for k, v in d.items() if v is not None}

def _omit_empty(fields: dict, required: tuple = ()) -> dict:
    # Drops None/""/[]/{} so optional fields are omitted; 0 and False are kept.
    return {
        key: value for key, value in fields.items()
        if key in required or value not in (None, "", [], {})
    }

def _qradar_token(cfg):
    return str(cfg.get("token") or "").strip()

def _qradar_auth(cfg):
    # The SEC token, when set, replaces username/password.
    if _qradar_token(cfg):
        return None
    return (cfg["username"], cfg["password"])

def _qradar_headers(cfg, headers):
    token = _qradar_token(cfg)
    return {**headers, "SEC": token} if token else headers

def _to_uuid(value) -> str:
    if value in (None, ""):
        return str(uuid.uuid4())
    return str(uuid.uuid5(uuid.NAMESPACE_OID, str(value)))

def _build_offense_ref(base_url, qradar_id: str) -> str:
    base_url = (base_url or "").rstrip("/")
    if base_url:
        return (
            f"{base_url}/console/do/sem/offensesummary"
            f"?appName=Sem&pageId=OffenseSummary&summaryId={qradar_id}"
        )
    return f"urn:qradar:offense:{qradar_id}"

def _resolve_verify_ssl(cfg, verify_key, url_key, default=True):
    if verify_key in cfg:
        return _as_bool(cfg.get(verify_key), default)

    url = str(cfg.get(url_key, "")).strip().lower()
    if url.startswith("http://"):
        return False
    if url.startswith("https://"):
        return True
    return default

def _resolve_encdec_decrypt_fn():
    candidates = [
        "Decrypt",
        "decrypt",
        "decrypt_value",
        "decrypt_data",
        "aes_decrypt"
    ]
    for name in candidates:
        fn = getattr(encdec, name, None)
        if callable(fn):
            return fn

    encdec_cls = getattr(encdec, "EncDec", None)
    if callable(encdec_cls):
        try:
            inst = encdec_cls()
            for name in candidates:
                fn = getattr(inst, name, None)
                if callable(fn):
                    return fn
        except Exception:
            pass

    return None

def _decrypt_secret(value):
    if not isinstance(value, str):
        return value
    if value == ENCDEC_MARKER:
        raise RuntimeError("encdec marker requires key-aware decrypt")
    if not value.startswith(ENC_PREFIX):
        return value

    cipher_text = value[len(ENC_PREFIX):]
    decrypt_fn = _resolve_encdec_decrypt_fn()
    if not callable(decrypt_fn):
        raise RuntimeError("qpylib.encdec decrypt function not available")
    return decrypt_fn(cipher_text)

def _decrypt_secret_by_key(name, stored_value):
    if not isinstance(stored_value, str):
        return stored_value

    if stored_value == ENCDEC_MARKER:
        cipher = encdec.Encryption({'name': name, 'user': ENCDEC_USER})
        return cipher.decrypt()

    return _decrypt_secret(stored_value)

def load_runtime_config():
    with open(config_path) as f:
        cfg = json.load(f)

    for key in SECRET_KEYS:
        if key in cfg and str(cfg.get(key, "")).strip():
            try:
                cfg[key] = _decrypt_secret_by_key(key, cfg[key])
            except Exception as e:
                add_polling_log(f"Failed to decrypt '{key}', using raw value: {str(e)}")
    return cfg

STATUS_ENUM = {
    "Event",
    "Incident",
    "Open",
    "Closed",
    "FalsePositive",
    "Obsolete"
}
STATUS_ENUM_LOOKUP = {value.casefold(): value for value in STATUS_ENUM}

def _load_alert_id_map() -> dict[str, str]:
    if not os.path.exists(id_map_path):
        return {}
    try:
        with open(id_map_path, 'r') as f:
            data = json.load(f)
        if isinstance(data, dict):
            return {str(k): str(v) for k, v in data.items()}
    except Exception as e:
        add_polling_log(f"Failed to load local alert-id map: {str(e)}")
    return {}


def _save_alert_id_map(id_map: dict[str, str]) -> None:
    tmp_path = f"{id_map_path}.tmp"
    with open(tmp_path, 'w') as f:
        json.dump(id_map, f, indent=2)
    os.replace(tmp_path, id_map_path)


def clear_alert_id_map() -> None:
    with _id_map_lock:
        if os.path.exists(id_map_path):
            os.remove(id_map_path)

# ---------------------------------------------------------------------------
# Category cache helpers
# ---------------------------------------------------------------------------

def _load_category_cache() -> dict:
    if not os.path.exists(category_cache_path):
        return {}
    try:
        with open(category_cache_path, 'r') as f:
            return json.load(f)
    except Exception:
        return {}


def _save_category_cache(cache: dict) -> None:
    tmp = category_cache_path + ".tmp"
    with open(tmp, 'w') as f:
        json.dump(cache, f, indent=2)
    os.replace(tmp, category_cache_path)


def clear_category_cache() -> None:
    with _category_cache_lock:
        if os.path.exists(category_cache_path):
            os.remove(category_cache_path)


def resolve_categories(low_level_names: list) -> list:
    """Map QRadar low-level category names to IDMEFv2 Category values.

    Uses a two-step QRadar lookup (low_level -> high_level) followed by a
    static mapping to IDMEFv2.  Results are persisted to category_cache.json
    so subsequent calls skip the API round-trips.
    """
    if not low_level_names:
        return ["Other.Undetermined"]

    runtime_config = load_runtime_config()
    verify_ssl = _resolve_verify_ssl(runtime_config, "verify_ssl_qradar", "qradar_host", True)
    headers = {"Version": "25.0", "Accept": "application/json"}
    auth = _qradar_auth(runtime_config)
    base_url = runtime_config["qradar_host"]

    with _category_cache_lock:
        cache = _load_category_cache()
        changed = False

        for name in low_level_names:
            if name in cache:
                continue
            try:
                # Step 1: low-level category name -> high_level_category_id
                r1 = requests.get(
                    f"{base_url}/api/data_classification/low_level_categories",
                    headers=_qradar_headers(runtime_config, headers),
                    params={"filter": f'name="{name}"'},
                    auth=auth,
                    verify=verify_ssl,
                    timeout=REQUEST_TIMEOUT_SECONDS
                )
                r1.raise_for_status()
                low_level_data = r1.json()

                if not low_level_data:
                    add_polling_log(f"Category '{name}': no low-level match, defaulting to Other.Undetermined")
                    cache[name] = ["Other.Undetermined"]
                    changed = True
                    continue

                high_level_id = low_level_data[0].get("high_level_category_id")

                # Step 2: high_level_category_id -> high-level name
                r2 = requests.get(
                    f"{base_url}/api/data_classification/high_level_categories",
                    headers=_qradar_headers(runtime_config, headers),
                    params={"filter": f'id="{high_level_id}"'},
                    auth=auth,
                    verify=verify_ssl,
                    timeout=REQUEST_TIMEOUT_SECONDS
                )
                r2.raise_for_status()
                high_level_data = r2.json()

                if not high_level_data:
                    add_polling_log(f"Category '{name}': no high-level match for id {high_level_id}, defaulting")
                    cache[name] = ["Other.Undetermined"]
                    changed = True
                    continue

                high_level_name = high_level_data[0].get("name", "Unknown")
                idmef_cats = CATEGORY_MAPPING.get(high_level_name, ["Other.Undetermined"])
                cache[name] = idmef_cats
                changed = True
                add_polling_log(f"Category resolved: '{name}' -> '{high_level_name}' -> {idmef_cats}")

            except Exception as e:
                # Do not cache on error so the next cycle retries
                add_polling_log(f"Category resolution failed for '{name}': {e}")

        if changed:
            try:
                _save_category_cache(cache)
            except Exception as e:
                add_polling_log(f"Failed to save category cache: {e}")

        # Collect deduplicated IDMEFv2 categories preserving first-seen order
        seen: set = set()
        result: list = []
        for name in low_level_names:
            for cat in cache.get(name, ["Other.Undetermined"]):
                if cat not in seen:
                    seen.add(cat)
                    result.append(cat)

        return result if result else ["Other.Undetermined"]


def normalize_status(status_value: str) -> list:
    normalized = STATUS_ENUM_LOOKUP.get(str(status_value or "").strip().casefold())
    if not normalized:
        raise ValueError(f"Invalid status '{status_value}'. Allowed values: {sorted(STATUS_ENUM)}")
    return [normalized]

def _platform_identity(cfg, additional_data):
    # Analyzer/Sensor identity: static config values, or QRadar server/host info.
    if _use_static_platform_data(cfg):
        def static_value(key):
            return str(cfg.get(key) or "").strip()

        entities = {}
        for role in ("analyzer", "sensor"):
            name = static_value(f"static_{role}_name")
            hostname = static_value(f"static_{role}_hostname")
            ip = static_value(f"static_{role}_ip")
            entities[role] = {
                "ID": _to_uuid(f"static-{role}:{hostname or name or ip}"),
                "IP": ip,
                "Name": name,
                "Hostname": hostname
            }
        version = static_value("static_qradar_version")
    else:
        server = additional_data.get("get_server_info") or {}
        host = additional_data.get("get_host_info") or {}
        entities = {
            "analyzer": {
                "ID": _to_uuid(server.get("server_id")),
                "IP": server.get("private_ip") or server.get("public_ip"),
                "Name": server.get("hostname"),
                "Hostname": server.get("hostname")
            },
            "sensor": {
                "ID": _to_uuid(host.get("id")),
                "IP": host.get("private_ip") or host.get("public_ip"),
                "Name": host.get("hostname"),
                "Hostname": host.get("hostname")
            }
        }
        version = host.get("version")

    entities["model"] = f"IBM Qradar {version}" if version else "IBM Qradar"
    return entities

def map_qradar_to_idmefv2(offense, additional_data, pred_id=None):

    credibility = offense.get("credibility", 5)
    try:
        confidence = (credibility or 0) / 10
    except TypeError:
        confidence = 0

    status_value = offense.get("status", "Incident")

    qradar_id = str(offense.get("id"))
    idmef_id = str(uuid.uuid4())
    runtime_config = load_runtime_config()
    # Organisation fields are intentionally not emitted by this connector for now.
    # They will be enriched by the gateway when available.
    organisation_id_placeholder = "IT12345678901"

    platform = _platform_identity(runtime_config, additional_data)

    analyzer = _omit_empty({
        **platform["analyzer"],
        "Model": platform["model"],
        "Category": [
            "SIEM.LOG"
        ],
        "ext-Category": ["Qradar SIEM"],
        "Data": [
            "Flow",
            "Log"
        ],
        "Method": [
            "Signature",
            "Statistical",
            "Monitor",
            "Correlation",
            "AI",
            "Heuristic"
        ],
        "ext-Method": ["CTI"],
        "UnLocation": "LT VIL"
    })

    sensor_entry = _omit_empty({
        **platform["sensor"],
        "Model": platform["model"],
        "UnLocation": "LT VIL"
    })

    idmef_alert = _omit_empty({
        "Version": "2.D.V09",
        "ID": idmef_id,
        "Type": ["Cyber"],
        "Cause": "Malicious",
        # "OrganisationName": "<set-by-gateway>",
        # "OrganisationId": organisation_id_placeholder,
        "Description": offense.get("description", "No description provided"),
        "Status": normalize_status(status_value),
        "Priority": define_priority(offense.get("magnitude", 5)),
        "Confidence": confidence,
        "Note": combine_notes(additional_data.get("get_offense_notes") or []),
        "CreateTime": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "StartTime": datetime.utcfromtimestamp(offense["start_time"] / 1000).isoformat() + "Z",
        "EndTime": datetime.utcfromtimestamp(offense["last_persisted_time"] / 1000).isoformat() + "Z",
        "Category": resolve_categories(offense.get("categories") or []),
        "AltCategory": offense.get("categories") or [],
        "Analyzer": analyzer,
        "Sensor": [sensor_entry],
        "Source": compose_sources(additional_data.get("get_source_ids_info",[] )),
        "Target": compose_targets(additional_data.get("get_destination_address_data") or []),
        "Ref": [_build_offense_ref(runtime_config.get("qradar_host"), qradar_id)],
        "AltNames": [qradar_id],
        "PredID": [str(pred_id)] if pred_id else []
    }, required=("Analyzer", "Version", "ID", "CreateTime"))
    return idmef_alert

def fetch_offenses_raw(filter_expression=None):
    qpylib.log('Fetching raw offenses from QRadar API', level='INFO')
    runtime_config = load_runtime_config()
    verify_ssl_qradar = _resolve_verify_ssl(runtime_config, "verify_ssl_qradar", "qradar_host", True)
    url = f"{runtime_config['qradar_host']}/api/siem/offenses"
    headers = {
        "Range": "items=0-99",
        "Version": "25.0",
        "Accept": "application/json"
    }
    params = {
        "sort": "+last_persisted_time,+id"
    }
    if filter_expression:
        params["filter"] = filter_expression
    resp = requests.get(
        url, headers=_qradar_headers(runtime_config, headers), params=params,
        auth=_qradar_auth(runtime_config),
        verify=verify_ssl_qradar,
        timeout=REQUEST_TIMEOUT_SECONDS
    )
    resp.raise_for_status()
    return resp.json()

def polling_worker():
    add_polling_log("Polling thread started")
    while not stop_event.is_set():
        try:
            with open(config_path, 'r') as f:
                current_config = json.load(f)

            last_time = current_config.get("last_checkpoint_ms")
            last_id   = current_config.get("last_checkpoint_id")
            ignored_statuses = get_ignored_qradar_statuses(current_config)
            with _id_map_lock:
                alert_id_map = _load_alert_id_map()
            map_changed = False

            filter_expr = build_cursor_filter(last_time, last_id, ignored_statuses)
            offenses = fetch_offenses_raw(filter_expr)

            if offenses:
                sent = 0
                for off in offenses:
                    qradar_id = str(off.get("id"))
                    previous_alert_id = alert_id_map.get(qradar_id)
                    alert = map_qradar_to_idmefv2(off, complete_data(off), previous_alert_id)

                    if send_to_external_system(alert):
                        alert_id_map[qradar_id] = alert["ID"]
                        map_changed = True
                        current_config["last_checkpoint_ms"] = off.get("last_persisted_time", last_time or 0)
                        current_config["last_checkpoint_id"] = off.get("id", last_id or 0)
                        sent += 1

                with open(config_path, 'w') as f:
                    json.dump(current_config, f, indent=4)

                if map_changed:
                    with _id_map_lock:
                        _save_alert_id_map(alert_id_map)

                add_polling_log(
                    f"Polled {len(offenses)} offenses, sent {sent}. "
                    f"cursor=({current_config.get('last_checkpoint_ms')},{current_config.get('last_checkpoint_id')})"
                )
            else:
                add_polling_log("No new/updated offenses after cursor.")
        except requests.exceptions.HTTPError as http_err:
            if http_err.response is not None and http_err.response.status_code in [401, 403]:
                stop_polling(f"Auth error ({http_err.response.status_code}) on {http_err.response.url}")
                break
            add_polling_log(f"HTTP error during polling: {http_err}")
        except Exception as e:
            add_polling_log(f"Polling error: {str(e)}")

        stop_event.wait(polling_interval)
    add_polling_log("Polling thread stopped")
    global polling_thread
    with _polling_state_lock:
        if polling_thread is threading.current_thread():
            polling_thread = None

def start_polling():
    global polling_thread

    with open(config_path, 'r') as f:
        current_config = json.load(f)

    required_fields = {
        "qradar_host": "QRadar IP address",
        "concerto_ip": "Receiver IP address"
    }
    if not _qradar_token(current_config):
        required_fields["username"] = "QRadar Username"
        required_fields["password"] = "QRadar Password"
    missing_fields = [label for key, label in required_fields.items()
                      if not str(current_config.get(key, "")).strip()]
    if missing_fields:
        error_msg = f"Missing required fields: {', '.join(missing_fields)}"
        add_polling_log(error_msg)
        return False, error_msg

    with _polling_state_lock:
        if polling_thread is not None and not polling_thread.is_alive():
            polling_thread = None

        if polling_thread is not None and polling_thread.is_alive():
            return False, "Polling already running"

        stop_event.clear()

        now_ms = int(time.time() * 1000)
        current_config["last_checkpoint_ms"] = now_ms
        current_config["last_checkpoint_id"] = 0
        current_config.pop("last_start_time", None)

        with open(config_path, 'w') as f:
            json.dump(current_config, f, indent=4)

        polling_thread = threading.Thread(target=polling_worker, daemon=True)
        polling_thread.start()
        return True, "Polling started"

def stop_polling(reason=None):
    global polling_thread
    stop_event.set()
    if reason:
        add_polling_log(f"Polling stopped: {reason}")

    thread_to_join = None
    with _polling_state_lock:
        if polling_thread is not None and polling_thread.is_alive():
            thread_to_join = polling_thread

    if thread_to_join is not None and thread_to_join is not threading.current_thread():
        thread_to_join.join(timeout=polling_interval + 5)

    with _polling_state_lock:
        if polling_thread is not None and not polling_thread.is_alive():
            polling_thread = None

    with open(config_path, 'r') as f:
        current_config = json.load(f)
    current_config.pop("last_start_time", None)
    with open(config_path, 'w') as f:
        json.dump(current_config, f, indent=4)
    return True


def add_polling_log(message):
    ts_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
    polling_logs.append({"ts": ts_utc, "msg": message})
    if len(polling_logs) > 100:
        polling_logs.pop(0)

def is_polling_active():
    global polling_thread
    with _polling_state_lock:
        if polling_thread is not None and not polling_thread.is_alive():
            polling_thread = None
        return polling_thread is not None and polling_thread.is_alive()

def clear_polling_logs():
    global polling_logs
    polling_logs.clear()


def send_to_external_system(alert):
    try:
        runtime_config = load_runtime_config()

        endpoint = runtime_config.get("concerto_ip")
        receiver_username = (runtime_config.get("receiver_username") or "").strip()
        receiver_password = runtime_config.get("receiver_password")
        verify_ssl_receiver = _resolve_verify_ssl(runtime_config, "verify_ssl_receiver", "concerto_ip", False)
        if not endpoint:
            add_polling_log("Concerto IP (endpoint) is not configured")
            raise ValueError("Concerto IP (endpoint) is not configured")

        add_polling_log("Attempting a new send...")

        post_kwargs = {
            "json": alert,
            "verify": verify_ssl_receiver
        }

        if receiver_username and receiver_password is not None:
            post_kwargs["auth"] = (receiver_username, receiver_password)

        response = requests.post(endpoint, timeout=REQUEST_TIMEOUT_SECONDS, **post_kwargs)

        if response.status_code == 200:
            add_polling_log("Successfully sent alert to external system.")
            return True
        else:
            error_msg = f"Failed to send alert: {response.status_code} - {response.text}"
            add_polling_log(error_msg)
            return False

    except Exception as e:
        add_polling_log(f"Exception sending alert: {str(e)}")
        return False

def _use_static_platform_data(cfg):
    return _as_bool(cfg.get("use_static_analyzer_data"), False)

def complete_data(offense):
    # Static mode skips the two admin-only endpoints (server and host info).
    static_mode = _use_static_platform_data(load_runtime_config())
    results = {
        "get_offense_notes": get_offense_notes(offense.get("id")),
        "get_server_info": {} if static_mode else get_server_info(),
        "get_host_info": {} if static_mode else get_host_info(),
        "get_source_ids_info": get_source_ids_info(offense.get("source_address_ids")),
        "get_destination_address_data": get_destination_address_data(offense.get("id")),
    }
    
    return results

def get_offense_notes(offense_id):
    headers = {
        "Version": "25.0",
        "Accept": "application/json"
    }

    runtime_config = load_runtime_config()
    verify_ssl_qradar = _resolve_verify_ssl(runtime_config, "verify_ssl_qradar", "qradar_host", True)
    url = f"{runtime_config['qradar_host']}/api/siem/offenses/{offense_id}/notes"
    try:
        response = requests.get(
            url,
            headers=_qradar_headers(runtime_config, headers),
            auth=_qradar_auth(runtime_config),
            verify=verify_ssl_qradar,
            timeout=REQUEST_TIMEOUT_SECONDS
        )
        response.raise_for_status()
        data = response.json()

        return data
    except Exception as e:
        qpylib.log(f"Error fetching offenses: {e}", level='ERROR')
        raise

def get_server_info():

    headers = {
        "Version": "25.0",
        "Accept": "application/json"
    }

    runtime_config = load_runtime_config()
    verify_ssl_qradar = _resolve_verify_ssl(runtime_config, "verify_ssl_qradar", "qradar_host", True)
    url = f"{runtime_config['qradar_host']}/api/system/servers"
    try:
        response = requests.get(
            url,
            headers=_qradar_headers(runtime_config, headers),
            auth=_qradar_auth(runtime_config),
            verify=verify_ssl_qradar,
            timeout=REQUEST_TIMEOUT_SECONDS
        )
        response.raise_for_status()
        data = response.json()

        if data:
            return data[0]
        else:
            return {}

    except Exception as e:
        qpylib.log(f"Error fetching offenses: {e}", level='ERROR')
        raise

def get_host_info():
    headers = {
        "Version": "25.0",
        "Accept": "application/json"
    }

    runtime_config = load_runtime_config()
    verify_ssl_qradar = _resolve_verify_ssl(runtime_config, "verify_ssl_qradar", "qradar_host", True)
    url = f"{runtime_config['qradar_host']}/api/config/deployment/hosts"
    try:
        response = requests.get(
            url,
            headers=_qradar_headers(runtime_config, headers),
            auth=_qradar_auth(runtime_config),
            verify=verify_ssl_qradar,
            timeout=REQUEST_TIMEOUT_SECONDS
        )
        response.raise_for_status()
        data = response.json()

        if data:
            return data[0]
        else:
            return {}
            
    except Exception as e:
        qpylib.log(f"Error fetching offenses: {e}", level='ERROR')
        raise

def get_source_ids_info(ids):
    result = [] 
    ids = ids or []
    
    runtime_config = load_runtime_config()
    verify_ssl_qradar = _resolve_verify_ssl(runtime_config, "verify_ssl_qradar", "qradar_host", True)

    headers = {
        "Version": "25.0",
        "Accept": "application/json"
    }

    for source_id in ids:
        url = f"{runtime_config['qradar_host']}/api/siem/source_addresses/{source_id}"
        try:
            response = requests.get(
                url,
                headers=_qradar_headers(runtime_config, headers),
                auth=_qradar_auth(runtime_config),
                verify=verify_ssl_qradar,
                timeout=REQUEST_TIMEOUT_SECONDS
            )
            response.raise_for_status()
            result.append(response.json())
            
        except Exception as e:
            qpylib.log(f"Error fetching offenses: {e}", level='ERROR')
            raise

    return result

def get_destination_address_data(offense_id):
    runtime_config = load_runtime_config()
    verify_ssl_qradar = _resolve_verify_ssl(runtime_config, "verify_ssl_qradar", "qradar_host", True)
    url = f"{runtime_config['qradar_host']}/api/siem/local_destination_addresses"

    headers = {
        "Version": "25.0",
        "Accept": "application/json"
    }

    filter_expr = f"offense_ids contains ({offense_id})"

    params = {
        "filter": filter_expr
    }

    try:
        response = requests.get(
            url,
            headers=_qradar_headers(runtime_config, headers),
            params=params,
            auth=_qradar_auth(runtime_config),
            verify=verify_ssl_qradar,
            timeout=REQUEST_TIMEOUT_SECONDS
        )
        response.raise_for_status()
        data = response.json()

        return data or []
    except Exception as e:
        qpylib.log(f"Error fetching offenses: {e}", level='ERROR')
        raise

def define_priority(value: int) -> str:
    if 0 <= value <= 1:
        return "Info"
    elif 2 <= value <= 3:
        return "Low"
    elif 4 <= value <= 6:
        return "Medium"
    elif 7 <= value <= 10:
        return "High"
    else:
        return "Medium"

def combine_notes(notes: list[dict]) -> str:
    return "\n".join(note.get("note_text", "") for note in notes if note.get("note_text"))

def compose_sources(sources: list[dict]) -> list[dict]:
    return [
        _omit_empty({
            "ID": str(uuid.uuid4()),
            "IP": src.get("source_ip"),
            "Hostname": ((src.get("hostnames") or [{}])[0].get("name")) or None,
            "User": ((src.get("users") or [{}])[0].get("username")) or None,
            "Port": [src["source_port"]] if src.get("source_port") is not None else []
        }, required=("ID",))
        for src in sources
    ]

def compose_targets(destinations: list[dict]) -> list[dict]:
    return [
        _omit_empty({
            "ID": str(uuid.uuid4()),
            "IP": dest.get("local_destination_ip"),
            "Hostname": ((dest.get("hostnames") or [{}])[0].get("name")) or None
        }, required=("ID",))
        for dest in destinations
        if dest.get("local_destination_ip")
    ]

def get_ignored_qradar_statuses(cfg: dict) -> list[str]:
    ignored = []
    if cfg.get("ignore_status_open"):
        ignored.append("OPEN")
    if cfg.get("ignore_status_closed"):
        ignored.append("CLOSED")
    if cfg.get("ignore_status_hidden"):
        ignored.append("HIDDEN")
    return ignored

def build_cursor_filter(last_time_ms: int | None, last_id: int | None, ignored_statuses: list[str] | None = None) -> str:
    ignored_statuses = ignored_statuses or []
    status_filter = " AND ".join([f'status!="{s}"' for s in ignored_statuses])

    if last_time_ms is None:
        T = int(time.time() * 1000)
        cursor_filter = f'last_persisted_time>{T}'
        return f'({cursor_filter}) AND ({status_filter})' if status_filter else cursor_filter
    if last_id is None:
        cursor_filter = f'last_persisted_time>{int(last_time_ms)}'
        return f'({cursor_filter}) AND ({status_filter})' if status_filter else cursor_filter

    cursor_filter = (f'(last_persisted_time>{int(last_time_ms)} '
                     f'OR (last_persisted_time={int(last_time_ms)} AND id>{int(last_id)}))')
    return f'({cursor_filter}) AND ({status_filter})' if status_filter else cursor_filter
