from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_jwt_extended import JWTManager
from flask_cors import CORS
from dotenv import load_dotenv
import os

load_dotenv()

db = SQLAlchemy()
jwt = JWTManager()

def create_app():
    app = Flask(__name__)
    
    # Configuration
    app.config['SECRET_KEY'] = 'dev-secret-key-change-later'
    app.config['JWT_SECRET_KEY'] = 'dev-jwt-secret-change-later'
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///vulnscanner.db'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config['UPLOAD_FOLDER'] = os.getenv('UPLOAD_FOLDER', 'uploads')
    
    # Initialize Plugins
    db.init_app(app)
    jwt.init_app(app)
    CORS(app)
    
    # Register API Blueprints
    from app.api.auth import auth_bp
    from app.api.scans import scans_bp
    
    app.register_blueprint(auth_bp, url_prefix='/api/auth')
    app.register_blueprint(scans_bp, url_prefix='/api/scans')
    
    # The Home Route (Perfectly aligned!)
    @app.route('/')
    def home():
        return "VulnScanner API is running perfectly!"
    
    # Create database tables automatically
    with app.app_context():
        db.create_all()
    
    return app