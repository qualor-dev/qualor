/** The modules of Node.js: they are loaded whatever the project has under the same name. */
export const NODE_MODULES: ReadonlySet<string> = new Set(
  `assert assert/strict async_hooks buffer child_process cluster console constants crypto dgram
   diagnostics_channel dns dns/promises domain events fs fs/promises http http2 https inspector
   inspector/promises module net os path path/posix path/win32 perf_hooks process punycode
   querystring readline readline/promises repl stream stream/consumers stream/promises stream/web
   string_decoder sys timers timers/promises tls trace_events tty url util util/types v8 vm wasi
   worker_threads zlib`.split(/\s+/),
);

/** The top-level modules of Python's standard library (`sys.stdlib_module_names`). */
export const PYTHON_MODULES: ReadonlySet<string> = new Set(
  `__future__ abc annotationlib argparse array ast asyncio atexit base64 bdb binascii bisect
   builtins bz2 cProfile calendar cmath cmd code codecs codeop collections colorsys compileall
   compression concurrent configparser contextlib contextvars copy copyreg csv ctypes curses
   dataclasses datetime dbm decimal difflib dis distutils doctest email encodings ensurepip enum
   errno faulthandler fcntl filecmp fileinput fnmatch fractions ftplib functools gc getopt getpass
   gettext glob graphlib grp gzip hashlib heapq hmac html http idlelib imaplib importlib inspect io
   ipaddress itertools json keyword linecache locale logging lzma mailbox marshal math mimetypes
   mmap modulefinder msvcrt multiprocessing netrc ntpath numbers opcode operator optparse os
   pathlib pdb pickle pickletools pkgutil platform plistlib poplib posix posixpath pprint profile
   pstats pty pwd py_compile pyclbr pydoc queue quopri random re readline reprlib resource
   rlcompleter runpy sched secrets select selectors shelve shlex shutil signal site smtplib socket
   socketserver sqlite3 ssl stat statistics string stringprep struct subprocess symtable sys
   sysconfig syslog tabnanny tarfile tempfile termios test textwrap threading time timeit tkinter
   token tokenize tomllib trace traceback tracemalloc tty turtle types typing unicodedata unittest
   urllib uuid venv warnings wave weakref webbrowser winreg winsound wsgiref xml xmlrpc zipapp
   zipfile zipimport zlib zoneinfo`.split(/\s+/),
);
