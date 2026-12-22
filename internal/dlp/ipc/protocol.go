// Package ipc is the protocol between the service and the session helpers:
// length-prefixed JSON frames over a named pipe (Windows) or a Unix socket
// (macOS, Linux). Each frame is a 4-byte big-endian length followed by a JSON
// Message. Frames are bounded per direction, and an oversized or malformed
// frame closes the connection.
//
// The service takes the user identity in events from the peer's OS
// credentials (PeerIdentity), never from message fields.
package ipc

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"sentinelgo/internal/consent/dialog"
	"sentinelgo/internal/dlp/events"
)

// Proto is the protocol version. A peer speaking another version is
// disconnected.
const Proto = 1

// Frame limits. Helpers send small messages; the service sends whole policy
// bundles.
const (
	MaxHelperFrame  = 256 << 10     // helper → service
	MaxServiceFrame = 2 * (8 << 20) // service → helper: a bundle (8 MB cap) plus room for re-encoding
)

// Message types.
const (
	TypeHello  = "hello"  // helper → service, first frame
	TypePolicy = "policy" // service → helper
	TypeClear  = "clear"  // service → helper: no DLP policy; stop the channels, stay connected
	TypeEvent  = "event"  // helper → service
	TypeStatus = "status" // helper → service
	TypePing   = "ping"   // either way
	TypeStop   = "stop"   // service → helper: exit

	TypeNotify       = "notify"        // service → helper: show a desktop notification
	TypeNotifyResult = "notify_result" // helper → service: whether it was shown

	TypeOpenProfile       = "open_profile"        // service → helper: present a configuration profile to the user
	TypeOpenProfileResult = "open_profile_result" // helper → service: whether it was presented

	TypeOpenURL       = "open_url"        // service → helper: open an enrollment link for the user
	TypeOpenURLResult = "open_url_result" // helper → service: whether it was opened

	TypeOfferEnroll       = "offer_enroll"        // service → helper: offer the user Enroll now (macOS, #545)
	TypeOfferEnrollAnswer = "offer_enroll_answer" // helper → service: the user's choice

	TypeAskOverride    = "ask_override"    // service → helper: a file was blocked; ask the user what to do (#336)
	TypeOverrideAnswer = "override_answer" // helper → service: the user's choice and reason

	TypeUserFile    = "user_file"     // helper → service: a file the user wrote to a share or sync folder (Windows, #330)
	TypeUserFileAck = "user_file_ack" // service → helper: the service has its own handle; close yours

	TypeSetProxy       = "set_proxy"        // service → helper: point the user's desktop proxy at the PAC URL, or clear it (Linux, #426)
	TypeSetProxyResult = "set_proxy_result" // helper → service: whether it was applied

	TypeAskConsent    = "ask_consent"    // service → helper: ask the device's owner to allow a command (#581)
	TypeConsentAnswer = "consent_answer" // helper → service: the owner's choice

	TypeShowMessage   = "show_message"   // service → helper: an admin's message as a modal dialog that waits for the user (#600)
	TypeMessageAnswer = "message_answer" // helper → service: what the user did with it

	TypeAskConnect    = "ask_connect"    // service → helper: ask the user before a self-service enrollment connects (#631)
	TypeConnectAnswer = "connect_answer" // helper → service: the user's choice

	TypeTray     = "tray"      // service → helper: the consent badge in the tray; a count of 0 removes it (#581)
	TypeTrayOpen = "tray_open" // helper → service: the user clicked the badge
)

// Notification levels.
const (
	LevelInfo     = "info"
	LevelWarning  = "warning"
	LevelCritical = "critical"
)

// ErrFrameTooLarge is returned for a frame over the reader's limit.
var ErrFrameTooLarge = errors.New("ipc: frame too large")

// Message is one frame. Exactly the field matching Type is set.
type Message struct {
	Proto  int             `json:"proto"`
	Type   string          `json:"type"`
	Hello  *Hello          `json:"hello,omitempty"`
	Policy json.RawMessage `json:"policy,omitempty"` // the bundle, as the server sent it
	Event  *events.Event   `json:"event,omitempty"`
	Status *Status         `json:"status,omitempty"`
	Notify *Notify         `json:"notify,omitempty"`
	// NotifyResult answers a Notify with the same ID.
	NotifyResult *NotifyResult `json:"notify_result,omitempty"`
	OpenProfile  *OpenProfile  `json:"open_profile,omitempty"`
	// OpenProfileResult answers an OpenProfile with the same ID.
	OpenProfileResult *OpenProfileResult `json:"open_profile_result,omitempty"`
	OpenURL           *OpenURL           `json:"open_url,omitempty"`
	// OpenURLResult answers an OpenURL with the same ID.
	OpenURLResult *OpenProfileResult `json:"open_url_result,omitempty"`
	OfferEnroll   *OfferEnroll       `json:"offer_enroll,omitempty"`
	// OfferEnrollAnswer answers an OfferEnroll with the same ID.
	OfferEnrollAnswer *OfferEnrollAnswer `json:"offer_enroll_answer,omitempty"`
	AskOverride       *AskOverride       `json:"ask_override,omitempty"`
	// OverrideAnswer answers an AskOverride with the same ID.
	OverrideAnswer *OverrideAnswer `json:"override_answer,omitempty"`
	UserFile       *UserFile       `json:"user_file,omitempty"`
	// UserFileAck answers a UserFile with the same ID.
	UserFileAck *UserFileAck `json:"user_file_ack,omitempty"`
	SetProxy    *SetProxy    `json:"set_proxy,omitempty"`
	// SetProxyResult answers a SetProxy with the same ID.
	SetProxyResult *SetProxyResult `json:"set_proxy_result,omitempty"`
	AskConsent     *AskConsent     `json:"ask_consent,omitempty"`
	// ConsentAnswer answers an AskConsent with the same ID.
	ConsentAnswer *ConsentAnswer `json:"consent_answer,omitempty"`
	ShowMessage   *ShowMessage   `json:"show_message,omitempty"`
	// MessageAnswer answers a ShowMessage with the same ID.
	MessageAnswer *MessageAnswer `json:"message_answer,omitempty"`
	AskConnect    *AskConnect    `json:"ask_connect,omitempty"`
	// ConnectAnswer answers an AskConnect with the same ID.
	ConnectAnswer *ConnectAnswer `json:"connect_answer,omitempty"`
	Tray          *Tray          `json:"tray,omitempty"`
}

// MaxTrayTooltip bounds Tray.Tooltip, in bytes.
const MaxTrayTooltip = 120

// ClipTooltip cuts s to MaxTrayTooltip bytes without splitting a character.
func ClipTooltip(s string) string {
	if len(s) <= MaxTrayTooltip {
		return s
	}
	s = s[:MaxTrayTooltip]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// Tray is the badge in the user's notification area (menu bar on macOS)
// while command requests wait for them (#581). Count 0 removes it. It has
// no answer; a click comes back as TypeTrayOpen, with no fields, and the
// service decides what that click may do.
type Tray struct {
	Count   int    `json:"count"`
	Tooltip string `json:"tooltip,omitempty"`
}

// AskConsent asks the device's owner whether a command an admin requested
// (or that they requested and an admin approved) may run on this device
// (#581). Script and Variables are shown read-only behind "View script".
// The service has already checked them against the request's hashes, and it
// records the hashes itself: the helper only returns a choice.
type AskConsent struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Message   string `json:"message"`
	Script    string `json:"script,omitempty"`
	Variables string `json:"variables,omitempty"`
	// Details are the request's parts for a dialog that lays them out
	// (Windows, #595); a helper that predates them ignores them and shows
	// Title and Message.
	Details *dialog.Details `json:"details,omitempty"`
}

// Choices in a ConsentAnswer.
const (
	ConsentAllow   = "allow"
	ConsentDeny    = "deny"
	ConsentDismiss = "dismiss" // closed or timed out without a choice: ask again later
)

// ConsentAnswer is the owner's choice: ConsentAllow, ConsentDeny or
// ConsentDismiss.
type ConsentAnswer struct {
	ID     string `json:"id"`
	Choice string `json:"choice"`
	Error  string `json:"error,omitempty"`
}

// ShowMessage asks a helper to show an admin's message as a modal dialog in
// front of its user's session and wait for a button (#600, the notify-user
// task's modal mode). Level is LevelInfo, LevelWarning or LevelCritical.
// Buttons are 1 or 2 labels, the first the default; none means OK. The
// helper closes the dialog unanswered after TimeoutSeconds. The text is
// never logged.
type ShowMessage struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Message        string   `json:"message"`
	Level          string   `json:"level"`
	Buttons        []string `json:"buttons,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

// Outcomes in a MessageAnswer.
const (
	MessageAnswered = "answered" // the user clicked Choice
	MessageClosed   = "closed"   // the user closed the dialog without a button
	MessageTimeout  = "timeout"  // nobody answered before the timeout
)

// MessageAnswer is what came of a ShowMessage: Outcome, the clicked button's
// label in Choice and when (AnsweredAt) for MessageAnswered. Error is set
// when the dialog couldn't be shown. The service takes the user from the
// connection, never from the helper.
type MessageAnswer struct {
	ID         string    `json:"id"`
	Outcome    string    `json:"outcome,omitempty"`
	Choice     string    `json:"choice,omitempty"`
	AnsweredAt time.Time `json:"answered_at,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// AskConnect asks the signed-in user whether to connect this device to the
// console a self-service download named (#631), before the agent enrolls:
// a dialog with Title/Message and the buttons Don't connect and Connect.
// The service writes the text; the console's host and organization in it
// come from the broker's attestation, so the dialog shows it as plain text.
type AskConnect struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Message string `json:"message"`
}

// Choices in a ConnectAnswer.
const (
	ConnectYes = "connect"
	ConnectNo  = "decline"
)

// ConnectAnswer is the user's choice: ConnectYes, ConnectNo, or "" when
// they closed the dialog, it timed out or couldn't be shown (Error says
// why); the service then asks again later.
type ConnectAnswer struct {
	ID     string `json:"id"`
	Choice string `json:"choice,omitempty"`
	Error  string `json:"error,omitempty"`
}

// SetProxy asks a Linux helper to point its user's desktop proxy setting
// (GNOME, KDE) at the upload inspection's PAC script, or with an empty
// PACURL to put the user's own setting back (#426). Windows and macOS
// redirect machine-wide from the service instead.
type SetProxy struct {
	ID     string `json:"id"`
	PACURL string `json:"pac_url,omitempty"`
}

// SetProxyResult says whether a helper applied a SetProxy. Reason is "" when
// it did; otherwise existing_proxy (the user has their own proxy: nothing
// changed), unsupported_desktop, unsupported_platform or error, with Error
// saying more.
type SetProxyResult struct {
	ID     string `json:"id"`
	Reason string `json:"reason,omitempty"`
	Error  string `json:"error,omitempty"`
}

// UserFile hands the service a file the user wrote to a network share or a
// cloud sync folder, which only the user's session can see (#330). Handle
// is the helper's own open handle (Windows: read and delete access, shared
// for reading); the service duplicates it out of the helper's process, so it
// scans the very file the helper opened and needs neither its path nor the
// user's credentials. The service acts on the handle, never on these path
// fields; Root and Label only describe the destination to the user.
type UserFile struct {
	ID      string `json:"id"`
	Handle  uint64 `json:"handle"`
	Channel string `json:"channel"` // file.network_share or file.cloud_sync
	Root    string `json:"root"`    // the watched drive or folder
	Label   string `json:"label,omitempty"`
}

// UserFileAck says the service has its own copy of the handle, or won't
// take it: either way the helper closes its handle.
type UserFileAck struct {
	ID string `json:"id"`
}

// AskOverride asks the user what to do about a file blocked by a
// block_override policy: go ahead with a reason, request an exception, or
// leave it (#336).
type AskOverride struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Message     string `json:"message"`
	CanOverride bool   `json:"can_override"`
	CanRequest  bool   `json:"can_request"`
}

// OverrideAnswer is the user's choice ("override", "request" or "cancel")
// and reason. The reason is personal data: never logged.
type OverrideAnswer struct {
	ID     string `json:"id"`
	Choice string `json:"choice"`
	Reason string `json:"reason,omitempty"`
	Error  string `json:"error,omitempty"`
}

// OpenURL asks the helper to open an MDM enrollment link (Windows'
// ms-device-enrollment: URI, #356) for its user, then show Title/Message.
// Helpers open only that scheme.
type OpenURL struct {
	ID      string `json:"id"`
	URL     string `json:"url"`
	Title   string `json:"title"`
	Message string `json:"message"`
}

// OpenProfile asks the helper to present a configuration profile (an MDM
// enrollment profile, #350) to its user: write it to the user's own files
// and open it, which registers it for review in System Settings, then open
// System Settings where it is installed and show Title/Message (#545).
type OpenProfile struct {
	ID      string `json:"id"`
	Name    string `json:"name"` // file name, e.g. "Enrollment.mobileconfig"
	Data    []byte `json:"data"`
	Title   string `json:"title"`
	Message string `json:"message"`
}

// OfferEnroll asks the helper to offer its user to enroll the Mac in device
// management now (#545): a dialog with Title/Message and the buttons Later
// and Enroll now.
type OfferEnroll struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Message string `json:"message"`
}

// Choices in an OfferEnrollAnswer.
const (
	ChoiceEnroll = "enroll"
	ChoiceLater  = "later"
)

// OfferEnrollAnswer is the user's choice (ChoiceEnroll or ChoiceLater; a
// dialog nobody answered is later).
type OfferEnrollAnswer struct {
	ID     string `json:"id"`
	Choice string `json:"choice"`
	Error  string `json:"error,omitempty"`
}

// OpenProfileResult says whether a helper presented an OpenProfile. Error is
// "" when it did.
type OpenProfileResult struct {
	ID    string `json:"id"`
	Error string `json:"error,omitempty"`
}

// Notify is a desktop notification an admin sends to the signed-in user.
type Notify struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Message string `json:"message"`
	Level   string `json:"level"` // LevelInfo, LevelWarning or LevelCritical
}

// NotifyResult says whether a helper showed a Notify. Error is "" when it
// did; otherwise it says why (the tool and exit status, never the text).
type NotifyResult struct {
	ID    string `json:"id"`
	Error string `json:"error,omitempty"`
}

// Hello introduces a helper. PID is informational: the service reads the
// peer's identity from the OS.
type Hello struct {
	PID          int               `json:"pid"`
	Version      string            `json:"version"`
	Capabilities map[string]string `json:"capabilities"`
}

// Status is a helper's state report.
type Status struct {
	State        string            `json:"state"` // e.g. "running", "idle"
	Capabilities map[string]string `json:"capabilities,omitempty"`
}

// Write sends m as one frame.
func Write(w io.Writer, m Message) error {
	m.Proto = Proto
	// No HTML escaping: it would grow a bundle full of "<" six-fold and push
	// a valid policy over the reader's frame limit.
	var enc bytes.Buffer
	e := json.NewEncoder(&enc)
	e.SetEscapeHTML(false)
	if err := e.Encode(m); err != nil {
		return fmt.Errorf("ipc: encode %s: %w", m.Type, err)
	}
	data := bytes.TrimSuffix(enc.Bytes(), []byte("\n"))
	if len(data) > MaxServiceFrame {
		return fmt.Errorf("%w: %s is %d bytes", ErrFrameTooLarge, m.Type, len(data))
	}
	buf := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(buf, uint32(len(data))) // #nosec G115 -- a message is far below 4 GiB
	copy(buf[4:], data)
	_, err := w.Write(buf)
	return err
}

// Read reads one frame of at most limit bytes. An oversized frame, a frame of
// another protocol version or one without a type is an error; the caller
// closes the connection.
func Read(r io.Reader, limit int) (Message, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Message{}, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if int64(n) > int64(limit) {
		return Message{}, fmt.Errorf("%w: %d bytes, limit %d", ErrFrameTooLarge, n, limit)
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return Message{}, err
	}
	var m Message
	if err := json.Unmarshal(data, &m); err != nil {
		return Message{}, fmt.Errorf("ipc: decode frame: %w", err)
	}
	if m.Proto != Proto {
		return Message{}, fmt.Errorf("ipc: protocol %d, want %d", m.Proto, Proto)
	}
	if m.Type == "" {
		return Message{}, errors.New("ipc: frame without a type")
	}
	return m, nil
}

// Identity is who is on the other end of a connection, from the OS.
type Identity struct {
	User      string // DOMAIN\user on Windows, the user name on Unix
	UID       string // SID on Windows, numeric uid on Unix
	PID       int
	SessionID string // Windows session id; the uid on Unix
	Exe       string // the peer's executable; "" if it couldn't be read
}

// SameExecutable reports whether id runs this process's own executable. The
// service only takes events from its own binary's `dlp-session`, not from any
// local program that connects.
func SameExecutable(id Identity) bool {
	self, err := os.Executable()
	if err != nil || id.Exe == "" {
		return false
	}
	return samePath(resolve(self), resolve(id.Exe))
}

func resolve(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// samePath compares paths, case-insensitively on Windows.
func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// Conn is one end of a service↔helper connection.
type Conn interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Close() error
}

// Listener accepts helper connections.
type Listener interface {
	Accept() (Conn, error)
	Close() error
}

// TrustedServer reports whether a helper may take policy from a server with
// identity id: the service account, or the helper's own user (who can only
// fool themselves). Any other user is a squatter.
func TrustedServer(id Identity) bool {
	return IsPrivileged(id) || SameUser(id)
}
