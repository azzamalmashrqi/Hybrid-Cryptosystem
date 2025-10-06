import os
import sys
import time
import random
import base64
import zlib
from io import BytesIO
from email.message import EmailMessage

# استيراد مكتبات خارجية
try:
    # Pycryptodomex ضرورية للتشفير
    from Cryptodome.Cipher import AES, PKCS1_OAEP
    from Cryptodome.PublicKey import RSA
    from Cryptodome.Random import get_random_bytes
    import requests
    # لا نستخدم PyWin32 في هذا الإصدار الآمن، لكن نتركها محذوفة للوضوح
except ImportError as e:
    print(f"خطأ: لم يتم العثور على المكتبة المطلوبة: {e}")
    print("يرجى التأكد من تثبيت المكتبات الأساسية (pip install pycryptodomex requests).")
    sys.exit(1)

# استيراد المكتبات المدمجة (تم إبقاؤها كبنية مرجعية)
import smtplib
import ftplib
import socket

# =======================================================
# 📌 إعدادات المحاكاة الأمنية (لأغراض التسجيل المحلي فقط)
# =======================================================

# 🛑 ملاحظة أمنية: تم إزالة كافة البيانات الحساسة.
# يتم استخدام هذه المتغيرات الآن كـ Placeholder فقط لتسجيل اسم الطريقة.

SMTP_SERVER = 'MOCK_SMTP_SERVER'
FTP_SERVER_IP = 'MOCK_FTP_SERVER'
PASTEBIN_USERNAME = 'MOCK_PASTEBIN_USER'
TRANSMIT_TARGET_IP = 'MOCK_SOCKET_TARGET'
LOG_FILE = 'exfil_log.txt'

# =======================================================
# I. دوال التشفير وفك التشفير (لم تتغير - اختبار كفاءة التشفير الهجين)
# =======================================================

def generate_keys():
    """تولد زوج مفاتيح RSA وتخزنهما محليًا."""
    print("جاري توليد مفاتيح RSA...")
    try:
        new_key = RSA.generate(2048)
        with open('key.pri', 'wb') as f:
            f.write(new_key.exportKey())
        with open('key.pub', 'wb') as f:
            f.write(new_key.publickey().exportKey())
        print("✅ تم توليد وحفظ المفاتيح بنجاح: key.pub و key.pri.")
    except Exception as e:
        print(f"❌ فشل توليد المفاتيح: {e}")
        sys.exit(1)

def get_rsa_cipher(keytype):
    """تقرأ المفتاح وتُنشئ كائن RSA Cipher."""
    key_file = f'key.{keytype}'
    if not os.path.exists(key_file):
        raise FileNotFoundError(f"ملف المفتاح '{key_file}' غير موجود. يرجى توليده أولاً.")
    with open(key_file, 'r') as f:
        key = f.read()
    rsakey = RSA.importKey(key)
    return (PKCS1_OAEP.new(rsakey), rsakey.size_in_bytes())

def encrypt(plaintext):
    """تشفير هجين باستخدام AES و RSA."""
    compressed_text = zlib.compress(plaintext)
    session_key = get_random_bytes(16)
    cipher_aes = AES.new(session_key, AES.MODE_EAX)
    ciphertext, tag = cipher_aes.encrypt_and_digest(compressed_text)
    
    cipher_rsa, _ = get_rsa_cipher('pub')
    encrypted_session_key = cipher_rsa.encrypt(session_key)
    
    msg_payload = encrypted_session_key + cipher_aes.nonce + tag + ciphertext
    encrypted = base64.encodebytes(msg_payload)
    return encrypted

def decrypt(encrypted):
    """فك تشفير هجين باستخدام RSA و AES."""
    encrypted_bytes = BytesIO(base64.decodebytes(encrypted))
    cipher_rsa, keysize_in_bytes = get_rsa_cipher('pri')
    
    encrypted_session_key = encrypted_bytes.read(keysize_in_bytes)
    nonce = encrypted_bytes.read(16)
    tag = encrypted_bytes.read(16)
    ciphertext = encrypted_bytes.read()
    
    session_key = cipher_rsa.decrypt(encrypted_session_key)
    cipher_aes = AES.new(session_key, AES.MODE_EAX, nonce)
    # التحقق من سلامة التشفير وفك التشفير
    decrypted = cipher_aes.decrypt_and_verify(ciphertext, tag) 
    
    plaintext = zlib.decompress(decrypted)
    return plaintext

# =======================================================
# II. دالة التسجيل الآمن الجديدة (تحل محل جميع قنوات التسريب)
# =======================================================

def secure_log(title, contents_b64, method_name, original_contents_b):
    """
    تسجيل معلومات الملف المشفر محليًا بدلاً من إرسالها خارجياً.
    
    الهدف الأكاديمي: محاكاة إرسال البيانات وإثبات نجاح التشفير/فك التشفير.
    """
    
    # 1. اختبار فك التشفير للتحقق من سلامة العملية
    try:
        decrypted_contents = decrypt(contents_b64)
        is_decrypted_ok = (decrypted_contents == original_contents_b)
    except Exception as e:
        is_decrypted_ok = False
        print(f"❌ فشل فك التشفير للملف {title}: {e}")
        
    # 2. كتابة النتائج إلى ملف السجل
    log_entry = f"""
=====================================================
[FILE] {title}
[METHOD] {method_name} (محاكاة قناة التسريب)
[TIMESTAMP] {time.ctime()}
-----------------------------------------------------
[ORIGINAL_SIZE] {len(original_contents_b)} bytes
[ENCRYPTED_SIZE] {len(contents_b64)} bytes
[DECRYPTION_TEST] {'نجح' if is_decrypted_ok else 'فشل'}

[ENCRYPTED_DATA_SNIPPET (Base64)]
{contents_b64[:200].decode()}...

[NOTE] تمت معالجة هذا الملف في بيئة آمنة ولم يتم تسريبه خارجياً.
=====================================================
"""
    try:
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(log_entry)
        print(f"✅ تم تسجيل وتحقق التشفير للملف '{title}' في {LOG_FILE}.")
    except Exception as e:
        print(f"❌ فشل كتابة سجل التسجيل: {e}")

# =======================================================
# III. دالة المنسق الرئيسية (مع تعديلات أمنية)
# =======================================================

# تم تحويل جميع الطرق إلى نفس دالة التسجيل الآمن
EXFIL_METHODS = {
    'outlook': secure_log, 'plain_email': secure_log,
    'plain_ftp': secure_log, 'transmit': secure_log,
    'ie_paste': secure_log, 'plain_paste': secure_log,
}

def find_docs(doc_type='.txt'):
    """تجوب المجلد الحالي (بشكل آمن) بحثًا عن ملفات محددة."""
    # 🛑 تعديل أمني: تم تغيير مسار البحث إلى المجلد الحالي ('.') فقط
    start_path = '.' 
    count = 0
    
    # إنشاء ملفات تجريبية آمنة إذا لم يتم العثور على أي شيء
    if not any(f.endswith(doc_type) for f in os.listdir(start_path)):
        print(f"⚠️ لم يتم العثور على ملفات {doc_type}. جاري إنشاء ملف تجريبي.")
        with open(f"test_doc{doc_type}", 'w', encoding='utf-8') as f:
            f.write("هذا ملف تجريبي آمن للاستخدام الأكاديمي والتحقق من التشفير.")
            
    for parent, _, filenames in os.walk(start_path):
        for filename in filenames:
            if filename.endswith(doc_type):
                document_path = os.path.join(parent, filename)
                # تجاهل ملف السجل وملفات المفاتيح
                if filename not in ['key.pub', 'key.pri', LOG_FILE]:
                    count += 1
                    yield document_path
    
    if count == 0:
        print(f"❌ لم يتم العثور على أي ملفات {doc_type} في المسار الحالي.")


def exfiltrate(document_path, method):
    """تنسق عملية التشفير والتسجيل الآمن."""
    print(f"\n--- جاري معالجة الملف: {document_path} لاختبار التشفير باستخدام محاكاة {method} ---")
    
    # قراءة المحتوى الأصلي
    try:
        with open(document_path, 'rb') as f: 
            original_contents = f.read()
    except Exception as e:
        print(f"❌ خطأ في قراءة الملف: {e}")
        return

    # التشفير
    try:
        encrypted_contents_b64 = encrypt(original_contents)
    except FileNotFoundError as e:
        print(f"❌ خطأ: {e}")
        return
    except Exception as e:
        print(f"❌ خطأ في عملية التشفير: {e}")
        return

    # التسجيل الآمن (محاكاة التسريب)
    title = os.path.basename(document_path)
    
    # يتم استدعاء دالة secure_log لجميع طرق التسريب
    EXFIL_METHODS[method](title, encrypted_contents_b64, method, original_contents)


# =======================================================
# التنفيذ الرئيسي
# =======================================================

if __name__ == '__main__':
    # الخطوة 1: توليد المفاتيح إذا لم تكن موجودة
    if not os.path.exists('key.pub') or not os.path.exists('key.pri'):
        generate_keys()
    
    # التأكد من حذف ملف السجل القديم لبدء جديد
    if os.path.exists(LOG_FILE):
        os.unlink(LOG_FILE)

    # الخطوة 2: تحديد هدف المعالجة الآمنة والطريقة (للتسجيل)
    DOCUMENT_TYPE = '.txt'  # يمكن تغييرها إلى .pdf أو .docx
    EXFIL_METHOD = 'plain_email' # يمكن تغييرها لأي اسم طريقة لتسجيله: 'plain_paste', 'transmit', إلخ.

    print(f"\n--- بدء عملية التحقق الأمني والتسجيل ({EXFIL_METHOD}) للنوع: {DOCUMENT_TYPE} ---")

    # الخطوة 3: التنفيذ
    for fpath in find_docs(doc_type=DOCUMENT_TYPE):
        exfiltrate(fpath, EXFIL_METHOD)
        
    print("\n=======================================================")
    print(f"✅ اكتملت عملية التحقق الآمن.")
    print(f"يرجى مراجعة ملف '{LOG_FILE}' لمعرفة سجلات التشفير وفك التشفير الناجحة.")
    print("=======================================================")
