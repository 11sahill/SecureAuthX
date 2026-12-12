import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import secrets
from datetime import datetime, timedelta, timezone
from flask import current_app, url_for, flash
from app.models import db, User

def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)

def generate_token(length=32) -> str:
    """Generates a secure random hex token."""
    return secrets.token_hex(length)

def send_email(to_email: str, subject: str, html_content: str, text_content: str):
    """Sends email via SMTP or fallback dev logger."""
    config = current_app.config
    
    # Check if SMTP credentials configured
    if config['MAIL_USERNAME'] and config['MAIL_PASSWORD']:
        try:
            msg = MIMEMultipart('alternative')
            msg['Subject'] = subject
            msg['From'] = config['MAIL_DEFAULT_SENDER']
            msg['To'] = to_email

            msg.attach(MIMEText(text_content, 'plain'))
            msg.attach(MIMEText(html_content, 'html'))

            server = smtplib.SMTP(config['MAIL_SERVER'], config['MAIL_PORT'])
            if config['MAIL_USE_TLS']:
                server.starttls()
            server.login(config['MAIL_USERNAME'], config['MAIL_PASSWORD'])
            server.sendmail(config['MAIL_DEFAULT_SENDER'], to_email, msg.as_string())
            server.quit()
            return True
        except Exception as e:
            print(f"[Email Error] Failed to send email via SMTP: {e}")

    # Dev Mode Fallback
    print(f"\n==================== [DEV MODE EMAIL SENDER] ====================")
    print(f"TO: {to_email}")
    print(f"SUBJECT: {subject}")
    print(f"CONTENT:\n{text_content}")
    print(f"=================================================================\n")
    return True

def send_verification_email(user: User):
    """Generates verification token and sends email."""
    token = generate_token(32)
    user.verification_token = token
    user.verification_token_expiry = utcnow() + timedelta(hours=24)
    db.session.commit()
    
    verify_url = url_for('auth.verify_email', token=token, _external=True)
    
    subject = "Verify Your SecureAuthX Account"
    text_content = f"Welcome to SecureAuthX, {user.username}!\n\nPlease verify your email address by visiting:\n{verify_url}\n\nThis link expires in 24 hours."
    html_content = f"""
    <div style="font-family: Arial, sans-serif; background-color: #0B0F19; color: #E2E8F0; padding: 30px; border-radius: 10px;">
        <h2 style="color: #00F2FE;">SecureAuthX Account Verification</h2>
        <p>Hello <strong>{user.username}</strong>,</p>
        <p>Thank you for registering on SecureAuthX. Please click the button below to verify your email address:</p>
        <p style="margin: 25px 0;">
            <a href="{verify_url}" style="background-color: #00F2FE; color: #0B0F19; padding: 12px 24px; font-weight: bold; text-decoration: none; border-radius: 6px;">Verify Email Address</a>
        </p>
        <p style="color: #94A3B8; font-size: 12px;">Or copy and paste this link in your browser:<br><a href="{verify_url}" style="color: #00F2FE;">{verify_url}</a></p>
    </div>
    """
    
    send_email(user.email, subject, html_content, text_content)
    return verify_url

def send_password_reset_email(user: User):
    """Generates password reset token and sends email."""
    token = generate_token(32)
    user.reset_password_token = token
    user.reset_password_expiry = utcnow() + timedelta(hours=1)
    db.session.commit()
    
    reset_url = url_for('auth.reset_password', token=token, _external=True)
    
    subject = "SecureAuthX - Password Reset Request"
    text_content = f"Hello {user.username},\n\nYou requested a password reset for your SecureAuthX account.\nVisit: {reset_url}\n\nThis link expires in 1 hour."
    html_content = f"""
    <div style="font-family: Arial, sans-serif; background-color: #0B0F19; color: #E2E8F0; padding: 30px; border-radius: 10px;">
        <h2 style="color: #00F2FE;">Password Reset Request</h2>
        <p>Hello <strong>{user.username}</strong>,</p>
        <p>We received a request to reset your password. Click the button below to proceed:</p>
        <p style="margin: 25px 0;">
            <a href="{reset_url}" style="background-color: #EF4444; color: #FFFFFF; padding: 12px 24px; font-weight: bold; text-decoration: none; border-radius: 6px;">Reset Password</a>
        </p>
        <p style="color: #94A3B8; font-size: 12px;">If you did not request this, please ignore this email.<br><a href="{reset_url}" style="color: #00F2FE;">{reset_url}</a></p>
    </div>
    """
    
    send_email(user.email, subject, html_content, text_content)
    return reset_url


def send_otp_email(user: User, otp_code: str, expiry_minutes: int = 5):
    """Sends a 6-digit login OTP code via configured SMTP or dev logger."""
    subject = "SecureAuthX - Login Verification OTP"
    text_content = (
        f"Hello {user.username},\n\n"
        f"Your one-time login verification code is: {otp_code}\n\n"
        f"This code expires in {expiry_minutes} minutes and can only be used once.\n"
        f"If you did not initiate this sign-in, secure your account immediately."
    )
    html_content = f"""
    <div style="font-family: Inter, Arial, sans-serif; background-color: #050505; color: #FFFFFF; padding: 30px; border-radius: 14px; border: 1px solid #2A0A12;">
        <h2 style="color: #FF1744; margin-top: 0;">SecureAuthX Login Verification</h2>
        <p style="color: #A1A1AA;">Hello <strong style="color: #FFFFFF;">{user.username}</strong>,</p>
        <p style="color: #A1A1AA;">Use the following single-use OTP to complete your sign-in:</p>
        <div style="margin: 24px 0; padding: 16px 24px; background-color: #0A0A0A; border: 1px solid #FF1744; border-radius: 10px; font-size: 28px; font-weight: 800; letter-spacing: 8px; text-align: center; color: #FFFFFF;">
            {otp_code}
        </div>
        <p style="color: #A1A1AA; font-size: 13px;">This code expires in {expiry_minutes} minutes and cannot be reused.</p>
    </div>
    """

    return send_email(user.email, subject, html_content, text_content)
