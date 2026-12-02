"""مولّد تلقائياً — مكتبة cheroot لـ APL.

خادم HTTP عالي الأداء.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية cheroot، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

CHEROOT_FUNCS = {
    "شيروت_سل_ادابتير": "cheroot.ssl.Adapter",
    "شيروت_سل_ادابتير_بيند": "cheroot.ssl.Adapter.bind",
    "شيروت_سل_ادابتير_جلب_ينفيرون": "cheroot.ssl.Adapter.get_environ",
    "شيروت_سل_ادابتير_ماكيفيل": "cheroot.ssl.Adapter.makefile",
    "شيروت_سل_ادابتير_وراب": "cheroot.ssl.Adapter.wrap",
    "شيروت_سل_بويلتين_بويلتين_SSL_ادابتير": "cheroot.ssl.builtin.BuiltinSSLAdapter",
    "شيروت_سل_بويلتين_بويلتين_SSL_ادابتير_بيند": "cheroot.ssl.builtin.BuiltinSSLAdapter.bind",
    "شيروت_سل_بويلتين_بويلتين_SSL_ادابتير_جلب_ينفيرون": "cheroot.ssl.builtin.BuiltinSSLAdapter.get_environ",
    "شيروت_سل_بويلتين_بويلتين_SSL_ادابتير_ماكيفيل": "cheroot.ssl.builtin.BuiltinSSLAdapter.makefile",
    "شيروت_سل_بويلتين_بويلتين_SSL_ادابتير_وراب": "cheroot.ssl.builtin.BuiltinSSLAdapter.wrap",
    "شيروت_سل_بيوبينسل_SSL_فيليوبجيكت_تدفق_ريدير": "cheroot.ssl.pyopenssl.SSLFileobjectStreamReader",
    "شيروت_سل_بيوبينسل_SSL_فيليوبجيكت_تدفق_وريتير": "cheroot.ssl.pyopenssl.SSLFileobjectStreamWriter",
    "شيروت_سل_بيوبينسل_SSL_فيليوبجيكت_ميكسين": "cheroot.ssl.pyopenssl.SSLFileobjectMixin",
    "شيروت_سل_بيوبينسل_SSL_فيليوبجيكت_ميكسين_ريدلين": "cheroot.ssl.pyopenssl.SSLFileobjectMixin.readline",
    "شيروت_سل_بيوبينسل_SSL_فيليوبجيكت_ميكسين_ريكف": "cheroot.ssl.pyopenssl.SSLFileobjectMixin.recv",
    "شيروت_سل_بيوبينسل_SSL_فيليوبجيكت_ميكسين_سيند": "cheroot.ssl.pyopenssl.SSLFileobjectMixin.send",
    "شيروت_سل_بيوبينسل_SSL_فيليوبجيكت_ميكسين_سيندال": "cheroot.ssl.pyopenssl.SSLFileobjectMixin.sendall",
    "شيروت_سل_بيوبينسل_SSL_كونيكتيون": "cheroot.ssl.pyopenssl.SSLConnection",
    "شيروت_سل_بيوبينسل_SSL_كونيكتيون_اكسيبت": "cheroot.ssl.pyopenssl.SSLConnection.accept",
    "شيروت_سل_بيوبينسل_SSL_كونيكتيون_بروكسي_ميتا": "cheroot.ssl.pyopenssl.SSLConnectionProxyMeta",
    "شيروت_سل_بيوبينسل_بي_افتح_SSL_ادابتير": "cheroot.ssl.pyopenssl.pyOpenSSLAdapter",
    "شيروت_سل_بيوبينسل_بي_افتح_SSL_ادابتير_بيند": "cheroot.ssl.pyopenssl.pyOpenSSLAdapter.bind",
    "شيروت_سل_بيوبينسل_بي_افتح_SSL_ادابتير_جلب_كونتيكست": "cheroot.ssl.pyopenssl.pyOpenSSLAdapter.get_context",
    "شيروت_سل_بيوبينسل_بي_افتح_SSL_ادابتير_جلب_ينفيرون": "cheroot.ssl.pyopenssl.pyOpenSSLAdapter.get_environ",
    "شيروت_سل_بيوبينسل_بي_افتح_SSL_ادابتير_ماكيفيل": "cheroot.ssl.pyopenssl.pyOpenSSLAdapter.makefile",
    "شيروت_سل_بيوبينسل_بي_افتح_SSL_ادابتير_وراب": "cheroot.ssl.pyopenssl.pyOpenSSLAdapter.wrap",
    "شيروت_سيرفير_HTTP_ريكويست": "cheroot.server.HTTPRequest",
    "شيروت_سيرفير_HTTP_ريكويست_اقرأ_ريكويست_سطر": "cheroot.server.HTTPRequest.read_request_line",
    "شيروت_سيرفير_HTTP_ريكويست_اقرأ_ريكويست_هيديرس": "cheroot.server.HTTPRequest.read_request_headers",
    "شيروت_سيرفير_HTTP_ريكويست_اكتب": "cheroot.server.HTTPRequest.write",
    "شيروت_سيرفير_HTTP_ريكويست_بارس_ريكويست": "cheroot.server.HTTPRequest.parse_request",
    "شيروت_سيرفير_HTTP_ريكويست_ريسبوند": "cheroot.server.HTTPRequest.respond",
    "شيروت_سيرفير_HTTP_ريكويست_سيمبل_ريسبونس": "cheroot.server.HTTPRequest.simple_response",
    "شيروت_سيرفير_HTTP_ريكويست_سيند_هيديرس": "cheroot.server.HTTPRequest.send_headers",
    "شيروت_سيرفير_HTTP_ريكويست_ينسور_هيديرس_سينت": "cheroot.server.HTTPRequest.ensure_headers_sent",
    "شيروت_سيرفير_HTTP_سيرفير": "cheroot.server.HTTPServer",
    "شيروت_سيرفير_HTTP_سيرفير_إيقاف": "cheroot.server.HTTPServer.stop",
    "شيروت_سيرفير_HTTP_سيرفير_امسح_إحصاءات": "cheroot.server.HTTPServer.clear_stats",
    "شيروت_سيرفير_HTTP_سيرفير_بدء": "cheroot.server.HTTPServer.start",
    "شيروت_سيرفير_HTTP_سيرفير_بروسيس_كون": "cheroot.server.HTTPServer.process_conn",
    "شيروت_سيرفير_HTTP_سيرفير_بريبار": "cheroot.server.HTTPServer.prepare",
    "شيروت_سيرفير_HTTP_سيرفير_بريبار_سوكيت": "cheroot.server.HTTPServer.prepare_socket",
    "شيروت_سيرفير_HTTP_سيرفير_بوت_كون": "cheroot.server.HTTPServer.put_conn",
    "شيروت_سيرفير_HTTP_سيرفير_بيند": "cheroot.server.HTTPServer.bind",
    "شيروت_سيرفير_HTTP_سيرفير_بيند_سوكيت": "cheroot.server.HTTPServer.bind_socket",
    "شيروت_سيرفير_HTTP_سيرفير_بيند_ونيكس_سوكيت": "cheroot.server.HTTPServer.bind_unix_socket",
    "شيروت_سيرفير_HTTP_سيرفير_خطأ_سجل": "cheroot.server.HTTPServer.error_log",
    "شيروت_سيرفير_HTTP_سيرفير_رونتيم": "cheroot.server.HTTPServer.runtime",
    "شيروت_سيرفير_HTTP_سيرفير_ريسولف_ريل_بيند_ادر": "cheroot.server.HTTPServer.resolve_real_bind_addr",
    "شيروت_سيرفير_HTTP_سيرفير_ساف_بدء": "cheroot.server.HTTPServer.safe_start",
    "شيروت_سيرفير_HTTP_سيرفير_سيرف": "cheroot.server.HTTPServer.serve",
    "شيروت_سيرفير_HTTP_كونيكتيون": "cheroot.server.HTTPConnection",
    "شيروت_سيرفير_HTTP_كونيكتيون_أغلق": "cheroot.server.HTTPConnection.close",
    "شيروت_سيرفير_HTTP_كونيكتيون_جلب_بير_كريدس": "cheroot.server.HTTPConnection.get_peer_creds",
    "شيروت_سيرفير_HTTP_كونيكتيون_ريسولف_بير_كريدس": "cheroot.server.HTTPConnection.resolve_peer_creds",
    "شيروت_سيرفير_HTTP_كونيكتيون_كومونيكات": "cheroot.server.HTTPConnection.communicate",
    "شيروت_سيرفير_أسقط_ونديرسكور_هيدير_ريدير": "cheroot.server.DropUnderscoreHeaderReader",
    "شيروت_سيرفير_جاتيوي": "cheroot.server.Gateway",
    "شيروت_سيرفير_جاتيوي_ريسبوند": "cheroot.server.Gateway.respond",
    "شيروت_سيرفير_جلب_سل_ادابتير_كلاس": "cheroot.server.get_ssl_adapter_class",
    "شيروت_سيرفير_حجم_تشيك_غلاف": "cheroot.server.SizeCheckWrapper",
    "شيروت_سيرفير_حجم_تشيك_غلاف_أغلق": "cheroot.server.SizeCheckWrapper.close",
    "شيروت_سيرفير_حجم_تشيك_غلاف_اقرأ": "cheroot.server.SizeCheckWrapper.read",
    "شيروت_سيرفير_حجم_تشيك_غلاف_التالي": "cheroot.server.SizeCheckWrapper.next",
    "شيروت_سيرفير_حجم_تشيك_غلاف_ريدلين": "cheroot.server.SizeCheckWrapper.readline",
    "شيروت_سيرفير_حجم_تشيك_غلاف_ريدلينيس": "cheroot.server.SizeCheckWrapper.readlines",
    "شيروت_سيرفير_كنون_طول_R_ملف": "cheroot.server.KnownLengthRFile",
    "شيروت_سيرفير_كنون_طول_R_ملف_أغلق": "cheroot.server.KnownLengthRFile.close",
    "شيروت_سيرفير_كنون_طول_R_ملف_اقرأ": "cheroot.server.KnownLengthRFile.read",
    "شيروت_سيرفير_كنون_طول_R_ملف_التالي": "cheroot.server.KnownLengthRFile.next",
    "شيروت_سيرفير_كنون_طول_R_ملف_ريدلين": "cheroot.server.KnownLengthRFile.readline",
    "شيروت_سيرفير_كنون_طول_R_ملف_ريدلينيس": "cheroot.server.KnownLengthRFile.readlines",
    "شيروت_سيرفير_مقطّع_R_ملف": "cheroot.server.ChunkedRFile",
    "شيروت_سيرفير_مقطّع_R_ملف_أغلق": "cheroot.server.ChunkedRFile.close",
    "شيروت_سيرفير_مقطّع_R_ملف_اقرأ": "cheroot.server.ChunkedRFile.read",
    "شيروت_سيرفير_مقطّع_R_ملف_اقرأ_تريلير_أسطر": "cheroot.server.ChunkedRFile.read_trailer_lines",
    "شيروت_سيرفير_مقطّع_R_ملف_ريدلين": "cheroot.server.ChunkedRFile.readline",
    "شيروت_سيرفير_مقطّع_R_ملف_ريدلينيس": "cheroot.server.ChunkedRFile.readlines",
    "شيروت_سيرفير_هيدير_ريدير": "cheroot.server.HeaderReader",
    "شيروت_كلي_TCP_سوكيت": "cheroot.cli.TCPSocket",
    "شيروت_كلي_ابليكاتيون": "cheroot.cli.Application",
    "شيروت_كلي_ابليكاتيون_ريسولف": "cheroot.cli.Application.resolve",
    "شيروت_كلي_ابليكاتيون_سيرفير": "cheroot.cli.Application.server",
    "شيروت_كلي_ابليكاتيون_سيرفير_ارجس": "cheroot.cli.Application.server_args",
    "شيروت_كلي_بارس_وسجي_بيند_ادر": "cheroot.cli.parse_wsgi_bind_addr",
    "شيروت_كلي_بارس_وسجي_بيند_لوكاتيون": "cheroot.cli.parse_wsgi_bind_location",
    "شيروت_كلي_بيند_لوكاتيون": "cheroot.cli.BindLocation",
    "شيروت_كلي_جاتيوي_يو": "cheroot.cli.GatewayYo",
    "شيروت_كلي_جاتيوي_يو_سيرفير": "cheroot.cli.GatewayYo.server",
    "شيروت_كلي_مجرد_سوكيت": "cheroot.cli.AbstractSocket",
    "شيروت_كلي_مين": "cheroot.cli.main",
    "شيروت_كلي_ونيكس_سوكيت": "cheroot.cli.UnixSocket",
    "شيروت_كونيكتيونس_بريفينت_سوكيت_ينهيريتانك": "cheroot.connections.prevent_socket_inheritance",
    "شيروت_كونيكتيونس_كونيكتيون_ماناجير": "cheroot.connections.ConnectionManager",
    "شيروت_كونيكتيونس_كونيكتيون_ماناجير_أغلق": "cheroot.connections.ConnectionManager.close",
    "شيروت_كونيكتيونس_كونيكتيون_ماناجير_إيقاف": "cheroot.connections.ConnectionManager.stop",
    "شيروت_كونيكتيونس_كونيكتيون_ماناجير_بوت": "cheroot.connections.ConnectionManager.put",
    "شيروت_كونيكتيونس_كونيكتيون_ماناجير_شغّل": "cheroot.connections.ConnectionManager.run",
    "شيروت_ماكيفيل_بوفيريد_وريتير": "cheroot.makefile.BufferedWriter",
    "شيروت_ماكيفيل_بوفيريد_وريتير_اكتب": "cheroot.makefile.BufferedWriter.write",
    "شيروت_ماكيفيل_تدفق_ريدير": "cheroot.makefile.StreamReader",
    "شيروت_ماكيفيل_تدفق_ريدير_اقرأ": "cheroot.makefile.StreamReader.read",
    "شيروت_ماكيفيل_تدفق_ريدير_يملك_بيانات": "cheroot.makefile.StreamReader.has_data",
    "شيروت_ماكيفيل_تدفق_وريتير": "cheroot.makefile.StreamWriter",
    "شيروت_ماكيفيل_تدفق_وريتير_اكتب": "cheroot.makefile.StreamWriter.write",
    "شيروت_ماكيفيل_ماك_ملف": "cheroot.makefile.MakeFile",
    "شيروت_وركيرس_ثريدبول_تروي_زيرو": "cheroot.workers.threadpool.TrueyZero",
    "شيروت_وركيرس_ثريدبول_ثريد_بول": "cheroot.workers.threadpool.ThreadPool",
    "شيروت_وركيرس_ثريدبول_ثريد_بول_إيقاف": "cheroot.workers.threadpool.ThreadPool.stop",
    "شيروت_وركيرس_ثريدبول_ثريد_بول_بدء": "cheroot.workers.threadpool.ThreadPool.start",
    "شيروت_وركيرس_ثريدبول_ثريد_بول_بوت": "cheroot.workers.threadpool.ThreadPool.put",
    "شيروت_وركيرس_ثريدبول_ثريد_بول_جرو": "cheroot.workers.threadpool.ThreadPool.grow",
    "شيروت_وركيرس_ثريدبول_ثريد_بول_شرينك": "cheroot.workers.threadpool.ThreadPool.shrink",
    "شيروت_وركيرس_ثريدبول_وركير_ثريد": "cheroot.workers.threadpool.WorkerThread",
    "شيروت_وركيرس_ثريدبول_وركير_ثريد_شغّل": "cheroot.workers.threadpool.WorkerThread.run",
    "شيروت_وسجي_جاتيوي": "cheroot.wsgi.Gateway",
    "شيروت_وسجي_جاتيوي_10": "cheroot.wsgi.Gateway_10",
    "شيروت_وسجي_جاتيوي_10_جلب_ينفيرون": "cheroot.wsgi.Gateway_10.get_environ",
    "شيروت_وسجي_جاتيوي_اكتب": "cheroot.wsgi.Gateway.write",
    "شيروت_وسجي_جاتيوي_بدء_ريسبونس": "cheroot.wsgi.Gateway.start_response",
    "شيروت_وسجي_جاتيوي_جاتيوي_طبّق": "cheroot.wsgi.Gateway.gateway_map",
    "شيروت_وسجي_جاتيوي_جلب_ينفيرون": "cheroot.wsgi.Gateway.get_environ",
    "شيروت_وسجي_جاتيوي_ريسبوند": "cheroot.wsgi.Gateway.respond",
    "شيروت_وسجي_جاتيوي_و_0": "cheroot.wsgi.Gateway_u0",
    "شيروت_وسجي_جاتيوي_و_0_جلب_ينفيرون": "cheroot.wsgi.Gateway_u0.get_environ",
    "شيروت_وسجي_سيرفير": "cheroot.wsgi.Server",
    "شيروت_وسجي_مسار_معلومات_ديسباتشير": "cheroot.wsgi.PathInfoDispatcher",
    "شيروت_يرورس_أقصى_حجم_يكسيديد": "cheroot.errors.MaxSizeExceeded",
    "شيروت_يرورس_بلات_سبيسيفيك_يرورس": "cheroot.errors.plat_specific_errors",
    "شيروت_يرورس_فاتال_SSL_اليرت": "cheroot.errors.FatalSSLAlert",
    "شيروت_يرورس_نو_SSL_خطأ": "cheroot.errors.NoSSLError",
}

CHEROOT_CONSTS = {
    "شيروت_سل_بويلتين_افتراضي_بوفير_SIZE": "cheroot.ssl.builtin.DEFAULT_BUFFER_SIZE",
    "شيروت_سيرفير_COLON": "cheroot.server.COLON",
    "شيروت_سيرفير_CRLF": "cheroot.server.CRLF",
    "شيروت_سيرفير_EMPTY": "cheroot.server.EMPTY",
    "شيروت_سيرفير_IS_GAE": "cheroot.server.IS_GAE",
    "شيروت_سيرفير_IS_PPC": "cheroot.server.IS_PPC",
    "شيروت_سيرفير_IS_UID_GID_ريسولفابل": "cheroot.server.IS_UID_GID_RESOLVABLE",
    "شيروت_سيرفير_IS_نوافذ": "cheroot.server.IS_WINDOWS",
    "شيروت_سيرفير_LF": "cheroot.server.LF",
    "شيروت_سيرفير_SPACE": "cheroot.server.SPACE",
    "شيروت_سيرفير_TAB": "cheroot.server.TAB",
    "شيروت_سيرفير_استيريسك": "cheroot.server.ASTERISK",
    "شيروت_سيرفير_سيميكولون": "cheroot.server.SEMICOLON",
    "شيروت_سيرفير_فوروارد_SLASH": "cheroot.server.FORWARD_SLASH",
    "شيروت_سيرفير_كوتيد_SLASH": "cheroot.server.QUOTED_SLASH",
    "شيروت_كونيكتيونس_IS_نوافذ": "cheroot.connections.IS_WINDOWS",
    "شيروت_ماكيفيل_SOCK_WRITE_بلوكسيز": "cheroot.makefile.SOCK_WRITE_BLOCKSIZE",
}

IMPORT_MODULES = ['cheroot', 'cheroot.cli', 'cheroot.connections', 'cheroot.errors', 'cheroot.makefile', 'cheroot.server', 'cheroot.ssl', 'cheroot.ssl.builtin', 'cheroot.ssl.pyopenssl', 'cheroot.workers.threadpool', 'cheroot.wsgi']
IMPORT_CHECK = r"(?<![\w.])(?:cheroot)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

CHEROOT_HELP = [
    "# cheroot - خادم HTTP عالي الأداء",
]

_CHEROOT_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _cheroot_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in CHEROOT_CONSTS:
        return CHEROOT_CONSTS[word]
    if word in CHEROOT_FUNCS:
        return CHEROOT_FUNCS[word] + (open_paren or "")
    return match.group(0)


def CHEROOT_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _CHEROOT_TOKEN.sub(_cheroot_replace, text)
