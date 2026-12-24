import sys
from pathlib import Path

RESCUE, XHTTP = Path("src/client/transport/h2/rescue.rs"), Path("src/client/transport/xhttp.rs")
KINDS = {
    "restores": [(RESCUE, "            entry.upload = upload;\n", "            let _ = upload;\n")],
    "again": [
        (XHTTP, "        entry.upload = Upload::Cut;\n        let skipped", "        let skipped"),
        (XHTTP, "            entry.is_sending = false;\n        }\n        if self.lost",
         "            entry.is_sending = false;\n            entry.upload = Upload::Cut;\n        }\n        if self.lost"),
        (XHTTP, "self.lost.is_some()\n            || skipped", "skipped"),
    ],
    "headers": [(XHTTP, "if link == download.link && ", "let _ = link;\n            if ")],
}
for path, old, new in KINDS[sys.argv[1]]:
    text = path.read_text()
    assert text.count(old) == 1, (sys.argv[1], old, text.count(old))
    path.write_text(text.replace(old, new))
