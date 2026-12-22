// Pemma Support: what a terminal in the viewer may write to the staff member's clipboard.
//
// A host's shell can print the escape sequence `ESC ] 52 ; c ; <base64> BEL`, which asks the terminal
// to put text on the clipboard. RustDesk decides that from the host-reported clipboard permission and
// a local option, and after one click saves "allow" for every later session with any salon. In the
// viewer the answer is one thing: whether the staff member turned on "Share clipboard" for this
// session. No prompt, nothing saved, no local option, and nothing the host reports counts.
//
// (This check is in Dart: the terminal's output reaches Dart as events, and the write is done here.
// The "Share clipboard" state itself is kept in the program and read through the bridge.)

import 'rustdesk_terminal.dart';

TerminalClipboardWritePermission pemmaViewerTerminalClipboardPermission(bool shared) =>
    shared
        ? TerminalClipboardWritePermission.allowed
        : TerminalClipboardWritePermission.denied;
