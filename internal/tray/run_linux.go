package tray

import (
	"fmt"
	"os"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"github.com/godbus/dbus/v5/prop"
)

// The badge on Linux desktops is a StatusNotifierItem on the user's session
// bus: KDE Plasma, Xfce, Cinnamon, MATE, Budgie, LXQt, and GNOME with an
// AppIndicator extension (Ubuntu ships one turned on) show it. With no
// StatusNotifierWatcher on the bus there is nowhere to show it, and Run
// returns an error; the helper tries again later. The owner is still asked
// by the dialog itself.

const (
	sniIface      = "org.kde.StatusNotifierItem"
	sniPath       = dbus.ObjectPath("/StatusNotifierItem")
	watcherName   = "org.kde.StatusNotifierWatcher"
	watcherPath   = dbus.ObjectPath("/StatusNotifierWatcher")
	watcherMethod = watcherName + ".RegisterStatusNotifierItem"
)

// pixmapSizes are the icon sizes offered; the host picks one.
var pixmapSizes = []int{16, 22, 24, 32, 48}

// pixmap is the spec's (iiay): width, height, ARGB32 in network byte order.
type pixmap struct {
	W, H int32
	Data []byte
}

// toolTip is the spec's (sa(iiay)ss).
type toolTip struct {
	IconName string
	Icon     []pixmap
	Title    string
	Text     string
}

// sniMethods are the item's methods: any click opens.
type sniMethods struct{ open func() }

func (m sniMethods) Activate(int32, int32) *dbus.Error          { m.open(); return nil }
func (m sniMethods) SecondaryActivate(int32, int32) *dbus.Error { m.open(); return nil }
func (m sniMethods) ContextMenu(int32, int32) *dbus.Error       { m.open(); return nil }
func (m sniMethods) Scroll(int32, string) *dbus.Error           { return nil }

func run(states <-chan State, open func()) error {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return fmt.Errorf("session bus: %w", err)
	}
	defer func() { _ = conn.Close() }()

	name := fmt.Sprintf("org.kde.StatusNotifierItem-%d-1", os.Getpid())
	if reply, err := conn.RequestName(name, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		return fmt.Errorf("request bus name %s: %v (reply %v)", name, err, reply)
	}

	ro := func(v any) *prop.Prop { return &prop.Prop{Value: v, Emit: prop.EmitFalse} }
	props, err := prop.Export(conn, sniPath, prop.Map{sniIface: {
		"Category":            ro("ApplicationStatus"),
		"Id":                  ro("sentinelgo-consent"),
		"Title":               ro("SentinelGo"),
		"Status":              ro("Passive"),
		"WindowId":            ro(uint32(0)),
		"IconName":            ro(""),
		"IconPixmap":          ro([]pixmap{}),
		"OverlayIconName":     ro(""),
		"OverlayIconPixmap":   ro([]pixmap{}),
		"AttentionIconName":   ro(""),
		"AttentionIconPixmap": ro([]pixmap{}),
		"AttentionMovieName":  ro(""),
		"ToolTip":             ro(toolTip{Icon: []pixmap{}}),
		"ItemIsMenu":          ro(false),
		"Menu":                ro(dbus.ObjectPath("/NO_DBUSMENU")),
	}})
	if err != nil {
		return fmt.Errorf("export properties: %w", err)
	}
	if err := conn.Export(sniMethods{open: open}, sniPath, sniIface); err != nil {
		return fmt.Errorf("export methods: %w", err)
	}
	node := &introspect.Node{
		Name: string(sniPath),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			prop.IntrospectData,
			{
				Name:       sniIface,
				Methods:    introspect.Methods(sniMethods{}),
				Properties: props.Introspection(sniIface),
				Signals: []introspect.Signal{
					{Name: "NewTitle"}, {Name: "NewIcon"}, {Name: "NewAttentionIcon"},
					{Name: "NewOverlayIcon"}, {Name: "NewToolTip"},
					{Name: "NewStatus", Args: []introspect.Arg{{Name: "status", Type: "s"}}},
				},
			},
		},
	}
	if err := conn.Export(introspect.NewIntrospectable(node), sniPath, "org.freedesktop.DBus.Introspectable"); err != nil {
		return fmt.Errorf("export introspection: %w", err)
	}

	register := func() error {
		return conn.Object(watcherName, watcherPath).Call(watcherMethod, 0, name).Err
	}
	if err := register(); err != nil {
		return fmt.Errorf("no tray on this desktop (%s): %w", watcherName, err)
	}

	// A desktop shell restart brings a new watcher, which knows nothing of
	// this item: register again.
	sigs := make(chan *dbus.Signal, 8)
	conn.Signal(sigs)
	_ = conn.AddMatchSignal(
		dbus.WithMatchInterface("org.freedesktop.DBus"),
		dbus.WithMatchMember("NameOwnerChanged"),
		dbus.WithMatchArg(0, watcherName),
	)

	for {
		select {
		case s, ok := <-states:
			if !ok {
				return nil
			}
			applySNI(conn, props, s)
		case sig := <-sigs:
			if sig == nil || sig.Name != "org.freedesktop.DBus.NameOwnerChanged" || len(sig.Body) < 3 {
				continue
			}
			if owner, _ := sig.Body[2].(string); owner != "" {
				_ = register()
			}
		}
	}
}

// applySNI shows s: Passive hides the item, Active shows it.
func applySNI(conn *dbus.Conn, props *prop.Properties, s State) {
	status := "Passive"
	if s.Count > 0 {
		icons := sniPixmaps(s.Count)
		props.SetMust(sniIface, "IconPixmap", icons)
		props.SetMust(sniIface, "AttentionIconPixmap", icons)
		props.SetMust(sniIface, "Title", s.Tooltip)
		props.SetMust(sniIface, "ToolTip", toolTip{Icon: []pixmap{}, Title: "SentinelGo", Text: s.Tooltip})
		_ = conn.Emit(sniPath, sniIface+".NewIcon")
		_ = conn.Emit(sniPath, sniIface+".NewTitle")
		_ = conn.Emit(sniPath, sniIface+".NewToolTip")
		status = "Active"
	}
	props.SetMust(sniIface, "Status", status)
	_ = conn.Emit(sniPath, sniIface+".NewStatus", status)
}

// sniPixmaps is the badge icon in each size, as ARGB32 big-endian with
// straight alpha.
func sniPixmaps(count int) []pixmap {
	out := make([]pixmap, 0, len(pixmapSizes))
	for _, size := range pixmapSizes {
		img := Icon(size, count)
		data := make([]byte, 0, size*size*4)
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				i := img.PixOffset(x, y)
				r, g, b, a := unpremultiply(img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3])
				data = append(data, a, r, g, b)
			}
		}
		out = append(out, pixmap{W: int32(size), H: int32(size), Data: data}) // #nosec G115 -- small sizes
	}
	return out
}
