from flask import Blueprint, request, jsonify, current_app
from flask_jwt_extended import jwt_required, get_jwt_identity
from werkzeug.utils import secure_filename
from app import db
from app.models.models import Scan
import os

scans_bp = Blueprint('scans', __name__)

@scans_bp.route('/upload', methods=['POST'])
@jwt_required()
def upload_apk():
    user_id = get_jwt_identity()
    
    if 'apk_file' not in request.files:
        return jsonify({'error': 'No APK file provided'}), 400
    
    file = request.files['apk_file']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
        
    if not file.filename.endswith('.apk'):
        return jsonify({'error': 'Only APK files are allowed'}), 400

    # Save the file securely
    filename = secure_filename(file.filename)
    upload_path = os.path.join(current_app.config['UPLOAD_FOLDER'], filename)
    os.makedirs(current_app.config['UPLOAD_FOLDER'], exist_ok=True)
    file.save(upload_path)
    
    # Save to database
    scan = Scan(user_id=user_id, apk_filename=filename)
    db.session.add(scan)
    db.session.commit()
    
    # NOTE: We will connect Celery here in a future step.
    # For now, we just acknowledge the upload.
    
    return jsonify({'scan_id': scan.id, 'message': 'Upload successful, scan pending.'}), 201

@scans_bp.route('/<scan_id>', methods=['GET'])
@jwt_required()
def get_scan(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    return jsonify({
        'id': scan.id,
        'apk_filename': scan.apk_filename,
        'status': scan.status,
        'created_at': scan.created_at.isoformat()
    }), 200