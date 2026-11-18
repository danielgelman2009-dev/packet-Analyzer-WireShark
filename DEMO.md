# הדגמת הסוקט למורה — צעד אחר צעד

## לפני שמתחילים
- לסגור חלונות שחורים ישנים של השרת/הלקוח (אם פתוחים).
- להפעיל את **`StartServer.bat`** (לחיצה כפולה בתיקיית הפרויקט).
- לפתוח ב-Visual Studio את **`packet Analyzer(WireShark).slnx`**.

---

## חלק א׳ — הקוד (ב-Visual Studio)

ב-Solution Explorer → התיקיות **`Shared/Network`** (משותף), **`Server/Network`** (שרת) ו-**`Client/Network`** (לקוח). להראות לפי הסדר של השכבות:

### 1. Windows API — `Shared/Network/WinSock.cs`
- שורות 35 והלאה: `[DllImport("ws2_32.dll")]` — כל פונקציות הרשת של Windows:
  `socket`, `bind`, `listen`, `accept`, `connect`, `send`, `recv`, `sendto`, `recvfrom`, `closesocket`.
- שורות 11–14: הקבועים של הפרוטוקול — `SOCK_STREAM` + `IPPROTO_TCP` מול `SOCK_DGRAM` + `IPPROTO_UDP`.

> "לא השתמשתי במחלקת ה-Socket המוכנה של ‎.NET — אני קורא ישירות ל-API של Windows."

### 2. My Socket — `Shared/Network/MySocket.cs`
| שורה | מה להראות |
|---|---|
| 6 | `enum SocketProtocol { Tcp, Udp }` |
| 61–62 | **יצירת הסוקט** — כאן נבחר TCP או UDP |
| 118 | `Bind` — השרת תופס IP + Port |
| 125 | `Listen` — השרת מאזין (TCP) |
| 133 | `Accept` — השרת מקבל לקוח (TCP) |
| 146 | `Connect` — הלקוח מתחבר (TCP) |
| 159 | `SendAll` — לולאה כי `send` יכול לשלוח רק חלק |
| 174 | `ReceiveExact` — לולאה כי TCP הוא זרם בתים |
| 193, 204 | `SendTo` / `ReceiveFrom` — UDP, בלי חיבור |
| 227 | `Close` |
| 242 | `MakeAddress` — IP עם `InetPtonW`, Port עם `htons` |

### 3. Protocol — `Shared/Network/Protocol.cs`
- שורה 28: `Send` — כל הודעה = **4 בתים של אורך** + JSON.
- שורה 38: `Receive` — קורא 4 בתים, ואז בדיוק את האורך.
- שורה 57: `SendDatagram` — ב-UDP אין צורך באורך (Datagram = הודעה שלמה).

> "TCP לא שומר גבולות בין הודעות, ולכן הגדרתי פרוטוקול עם כותרת אורך."

### 4. Server — `Server/Network/SocketServer.cs`
- שורות 15–17: **IP + Ports** — `127.0.0.1`, TCP `5050`, UDP `5051`.
- שורה 39: `AcceptLoop` — מקבל לקוחות TCP, **Thread לכל לקוח**.
- שורה 89: `UdpLoop` — מקבל Datagrams ועונה לכתובת של השולח.
- שורה 197: `HandleRequest` — הפקודות (`LOGIN`, `STATS`, `PACKETS`, `USERS`...).

### 5. Client — `Client/Network/SocketClient.cs`
- שורות 30–35: הלקוח שואל **IP, Protocol, Port**.
- `RunTcp` / `RunUdp` — שני מצבי העבודה.

### 6. החיבור לפרויקט — `Server/Program.cs`
- שורה 10: הרצה כלקוח (`client`).
- שורה 61: `AddHostedService<SocketServer>()` — שרת הסוקט עולה יחד עם השרת.

---

## חלק ב׳ — הרצה חיה

### 1. השרת
בחלון **"Packet Analyzer Server"** להראות:
```
Socket server listening on 127.0.0.1:5050 (TCP)
Socket server listening on 127.0.0.1:5051 (UDP)
```

### 2. לקוח TCP
לחיצה כפולה על **`StartClient.bat`**:
1. Enter (IP) → Enter (TCP) → Enter (Port 5050)
2. להראות: `Connected: 127.0.0.1:xxxxx -> 127.0.0.1:5050 (TCP)`
3. להתחבר עם מייל וסיסמה
4. פקודות: `info` → `ping` → `stats` → `packets 5`

בחלון השרת מופיע: `TCP client connected: ...`

### 3. הוכחה מ-Windows
לפתוח PowerShell ולהריץ:
```
netstat -ano | findstr "5050 5051"
```
רואים `LISTENING` (השרת) ושתי שורות `ESTABLISHED` (החיבור משני הצדדים).

### 4. לקוח UDP
עוד **`StartClient.bat`**:
1. Enter → `UDP` → Enter (Port 5051)
2. פקודות: `ping` → `info`
3. להראות: אין `Connected` — ב-UDP אין חיבור, וכל הודעה נשלחת לבד.

### 5. כמה לקוחות במקביל
לפתוח עוד `StartClient.bat` כשהראשון עדיין מחובר — שניהם עובדים (Thread לכל לקוח).

### 6. סגירה
`quit` בלקוח ה-TCP → בחלון השרת: `TCP client disconnected`.

---

## חלק ג׳ — מסמך התכנון
לפתוח את **`socket.md`**: החלופות, טבלת הציונים, TCP מול UDP, הפרוטוקול והמבנה הסופי.

---

## שאלות שהמורה עלול לשאול
- **למה לולאה ב-`SendAll`/`ReceiveExact`?** כי `send`/`recv` יכולים לטפל רק בחלק מהבתים.
- **למה 4 בתים של אורך?** כי TCP הוא זרם — בלי זה אי אפשר לדעת איפה הודעה נגמרת.
- **למה UDP בלי אורך?** כי ב-UDP כל Datagram מגיע שלם או לא מגיע בכלל.
- **למה Timeout ב-UDP?** כי חבילה שאבדה לא תגיע לעולם, ובלי Timeout הלקוח יחכה לנצח.
- **למה `htons`?** ברשת סדר הבתים הוא Big-Endian, והמחשב עובד ב-Little-Endian.
- **למה UDP על 5051?** ב-Windows UDP 5050 תפוס ע״י שירות מובנה; פורט שייך לפרוטוקול.
- **מי מממש את TCP עצמו?** מערכת ההפעלה — אני כתבתי את שכבת הסוקט והפרוטוקול מעליה.
