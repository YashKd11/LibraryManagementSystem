from flask import Flask, request, jsonify, render_template, session #type: ignore
from flask_sqlalchemy import SQLAlchemy #type: ignore
from datetime import datetime, timedelta, date
import hashlib
import re

app = Flask(__name__)
app.config['SECRET_KEY'] = 'library-management-secret-key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///library.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# Database Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    first_name = db.Column(db.String(50), nullable=False)
    last_name = db.Column(db.String(50), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    contact = db.Column(db.String(15), nullable=False)
    address = db.Column(db.Text, nullable=False)
    aadhar = db.Column(db.String(12), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    role = db.Column(db.String(10), default='user')  # 'user' or 'admin'
    membership_status = db.Column(db.String(20), default='active')
    registration_date = db.Column(db.Date, default=datetime.utcnow)
    membership_expiry = db.Column(db.Date)

class Book(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    media_type = db.Column(db.String(10), default='book')  # 'book' or 'movie'
    procurement_date = db.Column(db.Date, default=datetime.utcnow)
    quantity = db.Column(db.Integer, default=1)
    status = db.Column(db.String(20), default='available')

class Transaction(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    book_id = db.Column(db.Integer, db.ForeignKey('book.id'), nullable=False)
    issue_date = db.Column(db.Date, default=datetime.utcnow)
    due_date = db.Column(db.Date)
    return_date = db.Column(db.Date)
    fine_amount = db.Column(db.Float, default=0.0)
    fine_paid = db.Column(db.Boolean, default=False)
    status = db.Column(db.String(20), default='issued')

# Helper functions
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def validate_email(email):
    pattern = r'^[^\s@]+@[^\s@]+\.[^\s@]+$'
    return re.match(pattern, email) is not None

def validate_phone(phone):
    pattern = r'^[6-9]\d{9}$'
    return re.match(pattern, phone) is not None

def validate_aadhar(aadhar):
    pattern = r'^\d{12}$'
    return re.match(pattern, aadhar) is not None

def calculate_fine(issue_date, due_date, return_date=None):
    if return_date is None:
        return_date = date.today()
    
    if return_date <= due_date:
        return 0.0
    
    days_overdue = (return_date - due_date).days
    return round(days_overdue * 5.0, 2)

def create_admin_user():
    admin = User.query.filter_by(email='admin@library.com').first()
    if not admin:
        admin = User(
            first_name='Admin',
            last_name='User',
            email='admin@library.com',
            contact='9999999999',
            address='Library Admin Office',
            aadhar='999999999999',
            password_hash=hash_password('admin123'),
            role='admin',
            membership_status='active',
            membership_expiry=date.today() + timedelta(days=3650)
        )
        db.session.add(admin)
        db.session.commit()

with app.app_context():
    db.create_all()
    create_admin_user()

def login_required(f):
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Unauthorized'}), 401
        return f(*args, **kwargs)
    decorated_function.__name__ = f.__name__
    return decorated_function

def admin_required(f):
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session or session.get('role') != 'admin':
            return jsonify({'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    decorated_function.__name__ = f.__name__
    return decorated_function

# Routes
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/signup', methods=['POST'])
def signup():
    data = request.get_json()

    required_fields = ['firstName', 'lastName', 'email', 'contact', 'address', 'aadhar', 'password']
    for field in required_fields:
        if not str(data.get(field, "")).strip():
            return jsonify({'error': f'{field} is required'}), 400
        
    if not validate_email(data['email']):
        return jsonify({'error': 'Please enter a valid email address'}), 400
    if not validate_phone(data['contact']):
        return jsonify({'error': 'Please enter a valid 10-digit phone number'}), 400
    if not validate_aadhar(data['aadhar']):
        return jsonify({'error': 'Please enter a valid 12-digit Aadhar number'}), 400
    if len(str(data['password'])) < 6:
        return jsonify({'error': 'Password must be at least 6 characters long'}), 400

    if User.query.filter_by(email=data['email'].lower()).first():
        return jsonify({'error': 'Email already registered'}), 400
    if User.query.filter_by(aadhar=data['aadhar']).first():
        return jsonify({'error': 'Aadhar number already registered'}), 400
    if User.query.filter_by(contact=data['contact']).first():
        return jsonify({'error': 'Phone number already registered'}), 400

    try:
        expiry_date = date.today() + timedelta(days=365)
        new_user = User(
            first_name=data['firstName'].strip(),
            last_name=data['lastName'].strip(),
            email=data['email'].lower().strip(),
            contact=str(data['contact']).strip(),
            address=data['address'].strip(),
            aadhar=str(data['aadhar']).strip(),
            password_hash=hash_password(data['password']),
            membership_expiry=expiry_date
        )

        db.session.add(new_user)
        db.session.commit()

        return jsonify({'message': 'User registered successfully'}), 201

    except Exception as e:
        db.session.rollback()
        print("Signup error:", e)
        return jsonify({'error': 'Registration failed'}), 500

@app.route('/api/login', methods=['POST'])
def login():
    try:
        data = request.get_json()
        email = data.get('email')
        password = data.get('password')
        role = data.get('role', 'user')
        
        if not email or not password:
            return jsonify({'error': 'Email and password required'}), 400
        
        user = User.query.filter_by(email=email.lower().strip()).first()
        
        if user and user.password_hash == hash_password(password):
            if user.membership_status != 'active':
                return jsonify({'error': 'Your membership is not active'}), 403
            if role == 'admin' and user.role != 'admin':
                return jsonify({'error': 'Admin access denied'}), 403
            
            session['user_id'] = user.id
            session['role'] = user.role
            return jsonify({
                'message': 'Login successful',
                'user': {
                    'id': user.id,
                    'firstName': user.first_name,
                    'lastName': user.last_name,
                    'role': user.role,
                    'membershipStatus': user.membership_status
                }
            }), 200
        else:
            return jsonify({'error': 'Invalid credentials'}), 401
            
    except Exception as e:
        return jsonify({'error': 'Login failed'}), 500

@app.route('/api/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'message': 'Logged out successfully'}), 200

# Transaction routes
@app.route('/api/transactions/issue', methods=['POST'])
@login_required
def issue_book():
    try:
        data = request.get_json()
        book_id = data.get('bookId')
        member_id = data.get('memberId')
        
        if not book_id or not member_id:
            return jsonify({'error': 'Book ID and Member ID are required'}), 400
        
        book = Book.query.get(book_id)
        if not book:
            return jsonify({'error': 'Book not found'}), 404
        if book.status != 'available':
            return jsonify({'error': 'Book is not available for issue'}), 400
        
        member = User.query.get(member_id)
        if not member:
            return jsonify({'error': 'Member not found'}), 404
        if member.membership_status != 'active':
            return jsonify({'error': 'Member membership is not active'}), 400
        
        # Check authorization
        if session.get('role') != 'admin' and session.get('user_id') != member_id:
            return jsonify({'error': 'You can only issue books for yourself'}), 403
        
        issue_date = date.today()
        due_date = issue_date + timedelta(days=14)
        
        transaction = Transaction(
            user_id=member_id,
            book_id=book_id,
            issue_date=issue_date,
            due_date=due_date,
            status='issued'
        )
        
        book.status = 'issued'
        db.session.add(transaction)
        db.session.commit()
        
        return jsonify({
            'message': f'Book issued successfully',
            'dueDate': due_date.isoformat(),
            'transactionId': transaction.id
        }), 200
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': 'Book issue failed'}), 500

@app.route('/api/transactions/return', methods=['POST'])
@login_required
def return_book():
    try:
        data = request.get_json()
        book_id = data.get('bookId')
        member_id = data.get('memberId')
        
        if not book_id or not member_id:
            return jsonify({'error': 'Book ID and Member ID are required'}), 400
        
        transaction = Transaction.query.filter_by(
            book_id=book_id,
            user_id=member_id,
            status='issued'
        ).first()
        
        if not transaction:
            return jsonify({'error': 'No active transaction found'}), 404
        
        # Check authorization
        if session.get('role') != 'admin' and session.get('user_id') != member_id:
            return jsonify({'error': 'You can only return your own books'}), 403
        
        return_date = date.today()
        fine_amount = calculate_fine(transaction.issue_date, transaction.due_date, return_date)
        
        transaction.return_date = return_date
        transaction.fine_amount = fine_amount
        transaction.status = 'returned'
        
        book = Book.query.get(book_id)
        if book:
            book.status = 'available'
        
        db.session.commit()
        
        return jsonify({
            'message': 'Book returned successfully',
            'fineAmount': fine_amount,
            'returnDate': return_date.isoformat(),
            'transactionId': transaction.id
        }), 200
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': 'Book return failed'}), 500

@app.route('/api/transactions/pay-fine', methods=['POST'])
@login_required
def pay_fine():
    try:
        data = request.get_json()
        transaction_id = data.get('transactionId')
        payment_method = data.get('paymentMethod')
        
        if not transaction_id:
            return jsonify({'error': 'Transaction ID is required'}), 400
        
        transaction = Transaction.query.get(transaction_id)
        if not transaction:
            return jsonify({'error': 'Transaction not found'}), 404
        
        # Check authorization
        if session.get('role') != 'admin' and session.get('user_id') != transaction.user_id:
            return jsonify({'error': 'Unauthorized to pay this fine'}), 403
        
        if transaction.status != 'returned' or transaction.fine_amount <= 0:
            return jsonify({'error': 'No fine to pay'}), 400
        
        if transaction.fine_paid:
            return jsonify({'error': 'Fine already paid'}), 400
        
        transaction.fine_paid = True
        db.session.commit()
        
        return jsonify({
            'message': 'Fine payment processed successfully',
            'transactionId': transaction_id,
            'amountPaid': transaction.fine_amount
        }), 200
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': 'Fine payment failed'}), 500

@app.route('/api/transactions/check-availability', methods=['POST'])
@login_required
def check_availability():
    try:
        data = request.get_json()
        book_query = data.get('query', '').strip()
        
        if not book_query:
            return jsonify({'error': 'Book title or ID is required'}), 400
        
        if book_query.isdigit():
            books = Book.query.filter(
                (Book.title.ilike(f'%{book_query}%')) | 
                (Book.id == int(book_query))
            ).all()
        else:
            books = Book.query.filter(Book.title.like(f'%{book_query}%')).all()
        
        available_books = []
        for book in books:
            available_books.append({
                'id': book.id,
                'title': book.title,
                'mediaType': book.media_type,
                'status': book.status,
                'available': book.status == 'available'
            })
        
        return jsonify({'books': available_books}), 200
        
    except Exception as e:
        return jsonify({'error': 'Availability check failed'}), 500

# Reports routes
@app.route('/api/reports/active-issues')
@login_required
def get_active_issues():
    try:
        if session.get('role') == 'admin':
            transactions = Transaction.query.filter_by(status='issued').all()
        else:
            transactions = Transaction.query.filter_by(
                user_id=session['user_id'], 
                status='issued'
            ).all()
        
        issues = []
        for t in transactions:
            user = User.query.get(t.user_id)
            book = Book.query.get(t.book_id)
            days_overdue = 0
            if t.due_date and date.today() > t.due_date:
                days_overdue = (date.today() - t.due_date).days
            
            issues.append({
                'id': t.id,
                'bookId': t.book_id,
                'bookTitle': book.title if book else 'Unknown',
                'userId': t.user_id,
                'userName': f"{user.first_name} {user.last_name}" if user else 'Unknown',
                'issueDate': t.issue_date.isoformat(),
                'dueDate': t.due_date.isoformat(),
                'daysOverdue': days_overdue
            })
        
        return jsonify({'activeIssues': issues}), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to fetch active issues'}), 500

@app.route('/api/reports/memberships')
@login_required
def get_memberships():
    try:
        if session.get('role') == 'admin':
            users = User.query.all()
        else:
            users = [User.query.get(session['user_id'])]
        
        memberships = []
        for user in users:
            if user:
                memberships.append({
                    'id': user.id,
                    'firstName': user.first_name,
                    'lastName': user.last_name,
                    'email': user.email,
                    'membershipStatus': user.membership_status,
                    'registrationDate': user.registration_date.isoformat(),
                    'membershipExpiry': user.membership_expiry.isoformat()
                })
        
        return jsonify({'memberships': memberships}), 200
        
    except Exception as e:
        return jsonify({'error': 'Failed to fetch memberships'}), 500

@app.route('/api/reports/books')
@login_required
def get_media(name):
    media = Book.query.filter(Book.title.ilike(f"%{name}%")).first()

    if not media:
        return jsonify({'error': 'Media not found'}), 404

    return jsonify({
        "id": media.id,
        "name": media.title,
        "mediaType": media.media_type,
        "status": media.status,
        "procurementDate": str(media.procurement_date),
    }), 200


# Maintenance routes (Admin only)
@app.route('/api/maintenance/add-membership', methods=['POST'])
@login_required
@admin_required
def add_membership():
    try:
        data = request.get_json()
        required_fields = ['firstName', 'lastName', 'contact', 'address', 'aadhar']
        for field in required_fields:
            if not data.get(field):
                return jsonify({'error': f'{field} is required'}), 400
        
        # Generate unique email
        base_email = f"{data['firstName'].lower()}.{data['lastName'].lower()}@library.com"
        email = base_email
        counter = 1
        while User.query.filter_by(email=email).first():
            email = f"{data['firstName'].lower()}.{data['lastName'].lower()}{counter}@library.com"
            counter += 1
        
        expiry_date = date.today() + timedelta(days=365)
        if data.get('membershipDuration'):
            months = int(data['membershipDuration'])
            expiry_date = date.today() + timedelta(days=months * 30)
        
        new_user = User(
            first_name=data['firstName'],
            last_name=data['lastName'],
            email=email,
            contact=data['contact'],
            address=data['address'],
            aadhar=data['aadhar'],
            password_hash=hash_password('default123'),
            membership_expiry=expiry_date
        )
        
        db.session.add(new_user)
        db.session.commit()
        return jsonify({'message': 'Membership added successfully'}), 201
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': 'Failed to add membership'}), 500

@app.route('/api/maintenance/add-media', methods=['POST'])
@login_required
@admin_required
def add_media():
    try:
        data = request.get_json()

        if not data.get('name') or not data.get('mediaType'):
            return jsonify({'error': 'Name and media type are required'}), 400

        new_media = Book(
            title=data['name'],
            media_type=data['mediaType'],
            procurement_date=datetime.strptime(data['procurementDate'], '%Y-%m-%d').date()
                if data.get('procurementDate') else date.today(),
            quantity=int(data.get('quantity', 1)),
            status="available"
        )

        db.session.add(new_media)
        db.session.commit()

        return jsonify({'message': f"{data['mediaType']} added successfully"}), 201
    
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': 'Failed to add media'}), 500


# Update user profile (for user management)
@app.route('/api/maintenance/update-user', methods=['POST'])
@login_required
@admin_required
def update_user():
    try:
        data = request.get_json()
        user_id = data.get('userId')
        user = User.query.get(user_id)
        
        if not user:
            return jsonify({'error': 'User not found'}), 404
        
        if 'firstName' in data:
            user.first_name = data['firstName']
        if 'lastName' in data:
            user.last_name = data['lastName']
        if 'contact' in data:
            user.contact = data['contact']
        if 'address' in data:
            user.address = data['address']
        if 'membershipStatus' in data:
            user.membership_status = data['membershipStatus']
        if 'role' in data:
            user.role = data['role']
        
        db.session.commit()
        return jsonify({'message': 'User updated successfully'}), 200
        
    except Exception as e:
        db.session.rollback()
        return jsonify({'error': 'Failed to update user'}), 500

if __name__ == '__main__':
    app.run(debug=True)
