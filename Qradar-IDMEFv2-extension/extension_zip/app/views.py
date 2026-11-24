import os
import json
from flask import Blueprint, request, render_template, jsonify, current_app, send_from_directory
from qpylib import qpylib, encdec
from app.api import start_polling, stop_polling, polling_logs, clear_polling_logs, add_polling_log, clear_category_cache, clear_alert_id_map

viewsbp = Blueprint('viewsbp', __name__, url_prefix='/')

ENCDEC_MARKER = "__encdec__"
ENCDEC_USER = "qradar_idmefv2_polling"
STATIC_PLATFORM_KEYS = (
    'static_analyzer_name', 'static_analyzer_hostname', 'static_analyzer_ip',
    'static_sensor_name', 'static_sensor_hostname', 'static_sensor_ip',
    'static_qradar_version'
)

def _encrypt_secret(name, value):
    if not isinstance(value, str):
        value = str(value)

    cipher = encdec.Encryption({'name': name, 'user': ENCDEC_USER})

    try:
        cipher.encrypt(value)
        return ENCDEC_MARKER
    except Exception as e:
        qpylib.log(f"Secret encryption failed, storing plaintext temporarily: {e}", level='WARNING')
        return value

@viewsbp.route('/')
@viewsbp.route('/IDMEFv2Connector')
def IDMEFv2Connector():
    qpylib.log('Loading IDMEFv2Connector page', level='INFO')
    return render_template('IDMEFv2Connector.html')

@viewsbp.route('/api/polling/start', methods=['POST'])
def api_start_polling():
    try:
        started, msg = start_polling()
        if not started:
            return jsonify({"error": msg}), 400
        return jsonify({"status": msg}), 200
    except Exception as e:
        qpylib.log(f"Error starting polling: {e}", level='ERROR')
        return jsonify({"error": str(e)}), 500

@viewsbp.route('/api/polling/stop', methods=['POST'])
def api_stop_polling():
    try:
        stop_polling()
        return jsonify({"status": "stopped"}), 200
    except Exception as e:
        qpylib.log(f"Error stopping polling: {e}", level='ERROR')
        return jsonify({"error": str(e)}), 500

@viewsbp.route('/api/polling/logs')
def get_polling_logs():
    return jsonify(polling_logs)

@viewsbp.route('/api/polling/logs/clear', methods=['POST'])
def api_clear_polling_logs():
    try:
        clear_polling_logs()
        return jsonify({"status": "cleared"}), 200
    except Exception as e:
        qpylib.log(f"Error clearing polling logs: {e}", level='ERROR')
        return jsonify({"error": str(e)}), 500

@viewsbp.route('/api/polling/status')
def api_polling_status():
    try:
        from app.api import is_polling_active
        active = is_polling_active()
        return jsonify({"active": active}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@viewsbp.route('/api/config/update', methods=['POST'])
def update_config():
    try:
        data = request.json
        config_path = os.path.join(os.path.dirname(__file__), "config.json")

        with open(config_path, 'r') as f:
            config = json.load(f)

        password_keys = {'password', 'receiver_password', 'token'}

        cleared_receiver_credentials = bool(data.get('clear_receiver_credentials'))

        cleared_qradar_credentials = bool(data.get('clear_qradar_credentials'))

        if data.get('clear_token'):
            config['token'] = ''

        if cleared_qradar_credentials:
            config['username'] = ''
            config['password'] = ''

        if cleared_receiver_credentials:
            config['receiver_username'] = ''
            config['receiver_password'] = ''

        for key in [
            'qradar_host',
            'username',
            'password',
            'token',
            'ignore_status_open',
            'ignore_status_closed',
            'ignore_status_hidden',
            'concerto_ip',
            'receiver_username',
            'receiver_password',
            'verify_ssl_qradar',
            'verify_ssl_receiver',
            'use_static_analyzer_data',
            *STATIC_PLATFORM_KEYS
        ]:
            if key in data:
                if cleared_receiver_credentials and key in {'receiver_username', 'receiver_password'}:
                    continue
                if cleared_qradar_credentials and key in {'username', 'password'}:
                    continue
                if key in password_keys and not str(data.get(key, '')).strip():
                    continue
                if key in password_keys:
                    config[key] = _encrypt_secret(key, data[key])
                else:
                    config[key] = data[key]

        with open(config_path, 'w') as f:
            json.dump(config, f, indent=2)

        return jsonify({
            "status": "updated",
            "cleared_receiver_credentials": cleared_receiver_credentials,
            "cleared_qradar_credentials": cleared_qradar_credentials,
            "has_password": bool(str(config.get("password", "")).strip()),
            "has_receiver_password": bool(str(config.get("receiver_password", "")).strip()),
            "has_token": bool(str(config.get("token", "")).strip())
        }), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@viewsbp.route('/api/polling/send_log', methods=['POST'])
def api_send_log():
    try:
        data = request.json
        msg = data.get('message')
        if not msg:
            return jsonify({"error": "Missing message"}), 400

        add_polling_log(msg)

        return jsonify({"status": "log added"}), 200
    except Exception as e:
        qpylib.log(f"Error receiving log from frontend: {e}", level='ERROR')
        return jsonify({"error": str(e)}), 500

@viewsbp.route('/api/config/get', methods=['GET'])
def get_config():
    try:
        config_path = os.path.join(os.path.dirname(__file__), "config.json")
        with open(config_path) as f:
            config = json.load(f)

        return jsonify({
            "username": config.get("username", ""),
            "concerto_ip": config.get("concerto_ip", ""),
            "qradar_host": config.get("qradar_host", ""),
            "ignore_status_open": config.get("ignore_status_open", False),
            "ignore_status_closed": config.get("ignore_status_closed", False),
            "ignore_status_hidden": config.get("ignore_status_hidden", False),
            "receiver_username": config.get("receiver_username", ""),
            "verify_ssl_qradar": config.get("verify_ssl_qradar", True),
            "verify_ssl_receiver": config.get("verify_ssl_receiver", False),
            "has_password": bool(str(config.get("password", "")).strip()),
            "has_receiver_password": bool(str(config.get("receiver_password", "")).strip()),
            "has_token": bool(str(config.get("token", "")).strip()),
            "use_static_analyzer_data": config.get("use_static_analyzer_data", False),
            **{key: config.get(key, "") for key in STATIC_PLATFORM_KEYS}
        }), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@viewsbp.route('/api/category-cache/clear', methods=['POST'])
def api_clear_category_cache():
    try:
        clear_category_cache()
        return jsonify({"status": "cleared"}), 200
    except Exception as e:
        qpylib.log(f"Error clearing category cache: {e}", level='ERROR')
        return jsonify({"error": str(e)}), 500

@viewsbp.route('/api/alert-id-map/clear', methods=['POST'])
def api_clear_alert_id_map():
    try:
        clear_alert_id_map()
        return jsonify({"status": "cleared"}), 200
    except Exception as e:
        qpylib.log(f"Error clearing alert-id map: {e}", level='ERROR')
        return jsonify({"error": str(e)}), 500

@viewsbp.route('/favicon.ico')
def favicon():
    return send_from_directory(current_app.static_folder, 'favicon-16x16.png')