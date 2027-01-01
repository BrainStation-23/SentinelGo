package shared

import "time"

type SystemInfo struct {
	Timestamp    time.Time  `json:"timestamp"`
	Hostname     string     `json:"hostname"`
	Uptime       uint64     `json:"uptime"`
	CPU          CPUInfo    `json:"cpu"`
	Memory       MemoryInfo `json:"memory"`
	Disk         DiskInfo   `json:"disk"`
	Network      []NetInfo  `json:"network"`
	MACAddress   string     `json:"mac_address"`
	SerialNumber string     `json:"serial_number"`
	// SerialSource is where SerialNumber came from: bios, system_product,
	// baseboard, dmi_product, dmi_chassis, dmi_board, dmidecode,
	// machine_id, sp_hardware, ioreg or hostname (no serial found) (#610).
	SerialSource string `json:"serial_source"`
	// AssetTag is the SMBIOS asset tag, "" when unset, a placeholder or
	// the platform has none (macOS) (#610).
	AssetTag       string `json:"asset_tag"`
	HardwareModel  string `json:"hardware_model"`
	OSQueryVersion string `json:"osquery_version"`
	// BatteryCondition, FQDN and ChassisType are nil when they couldn't be
	// read and "" when the device has none (no battery, no domain), which
	// clears the stored value (#722).
	BatteryCondition *string            `json:"battery_condition,omitempty"`
	LocalUsers       []UserWithGroup    `json:"local_users"`
	UserIdentity                        // local_admin_members, signed_in_users, … (#223)
	LastRestart      string             `json:"last_restart"`
	AgentVersion     string             `json:"agent_version"`
	FQDN             *string            `json:"fqdn,omitempty"`
	ChassisType      *string            `json:"chassis_type,omitempty"`
	KernelVersion    string             `json:"kernel_version"`
	GPUs             []GPU              `json:"gpus"`
	RAMs             RAMInfo            `json:"rams"`
	Disks            []DiskDevice       `json:"disks"`
	FirmwareType     string             `json:"firmware_type"`
	FirmwareVendor   string             `json:"firmware_vendor"`
	FirmwareVersion  string             `json:"firmware_version"`
	TPMVersion       string             `json:"tpm_version"`
	NetworkAdapters  []NetAdapter       `json:"network_adapters"`
	Peripherals      []PeripheralDevice `json:"peripherals"`
	Displays         []Display          `json:"display"`
	CPUInfoDetailed  CPUInfoDetailed    `json:"cpu_info_detailed"`
	AudioDevices     []AudioDevice      `json:"audio_devices"`
	Printers         []Printer          `json:"printers"`
	OSInformation    OSInformation      `json:"os_information"`
	SecurityInfo     SecurityInfo       `json:"security_info"`

	// MDM is the device's MDM enrollment state and the identifiers MDM uses
	// (#349). nil on platforms without a collector.
	MDM *MDMInfo `json:"mdm,omitempty"`

	// Board is the motherboard (#611); nil on macOS and when it couldn't
	// be read.
	Board *Board `json:"board,omitempty"`
	// Batteries are the internal batteries with their serial and wear
	// (#611); empty on a machine without one, nil when collection failed.
	Batteries []Battery `json:"batteries"`

	// PowerTelemetry summarises the window since the last successful
	// inventory upload (#198). The scheduler fills it in just before an
	// upload; it is not part of the inventory fingerprint.
	PowerTelemetry *PowerTelemetry `json:"power_telemetry,omitempty"`

	// LastRejectedUpload is the latest inventory upload the server refused
	// since the last accepted one (#723). The scheduler fills it in just
	// before an upload; it is not part of the inventory fingerprint.
	LastRejectedUpload *RejectedUpload `json:"last_rejected_upload,omitempty"`
}

// RejectedUpload describes an upload the server refused (4xx). It carries no
// part of the payload or of the server's message.
type RejectedUpload struct {
	At     string `json:"at"`     // ISO 8601 UTC
	RPC    string `json:"rpc"`    // e.g. "agent_enqueue_inventory"
	Status int    `json:"status"` // HTTP status
	Code   string `json:"code"`   // server error code, e.g. "22P02"; "http_400" when it sent none
}

// PowerTelemetry is the inventory payload's power_telemetry object: the
// average CPU usage over the window since the last successful upload.
// Samples counts completed sampling intervals, so Samples ×
// SampleIntervalSeconds is roughly how long the machine was awake.
//
// The rest is measured power (#199). OnACSamples counts ticks the OS
// reported AC power, and is left out when it never reported a power source
// (desktops and VMs without a battery). MeasuredSamples counts ticks with a
// real reading of the machine's draw, MeasuredWattsAvg is their average and
// MeasuredSource is where most of them came from ("battery" or
// "apple_system_power"). The measured_* fields are left out when nothing was
// measured.
type PowerTelemetry struct {
	WindowStart           string  `json:"window_start"`
	WindowEnd             string  `json:"window_end"`
	Samples               int     `json:"samples"`
	SampleIntervalSeconds int     `json:"sample_interval_seconds"`
	CPUUsageAvgPercent    float64 `json:"cpu_usage_avg_percent"`

	OnACSamples      *int    `json:"on_ac_samples,omitempty"`
	MeasuredSamples  int     `json:"measured_samples,omitempty"`
	MeasuredWattsAvg float64 `json:"measured_watts_avg,omitempty"`
	MeasuredSource   string  `json:"measured_source,omitempty"`
}

type CPUInfo struct {
	ModelName string  `json:"model_name"`
	Cores     int     `json:"cores"`
	Usage     float64 `json:"usage_percent"`
}

type CPUInfoDetailed struct {
	Processor          string `json:"processor"`
	ClockSpeed         string `json:"clock_speed"`
	NumberCores        int    `json:"number_cores"`
	NumberLogicalCores int    `json:"number_logical_cores"`
	ArchitectureType   string `json:"architecture_type"`
	Manufacturer       string `json:"manufacturer"`
}

type MemoryInfo struct {
	Total uint64  `json:"total"`
	Used  uint64  `json:"used"`
	Free  uint64  `json:"free"`
	Usage float64 `json:"usage_percent"`
}

type DiskInfo struct {
	Total uint64 `json:"total"`
	Used  uint64 `json:"used"`
	Free  uint64 `json:"free"`
}

type NetInfo struct {
	Name      string `json:"name"`
	BytesSent uint64 `json:"bytes_sent"`
	BytesRecv uint64 `json:"bytes_recv"`
	MACAddr   string `json:"mac_address"`
}

type DiskDevice struct {
	FreeCapacity     uint64 `json:"free_capacity"`
	Description      string `json:"description"`
	Type             string `json:"type"`
	Capacity         uint64 `json:"capacity"`
	EncryptionStatus string `json:"encryption_status"`
	EncryptionType   string `json:"encryption_type"`
	SerialNumber     string `json:"serial_number"`
	Manufacturer     string `json:"manufacturer"`
	DriveLetter      string `json:"drive_letter,omitempty"`
	DriveType        string `json:"drive_type"`
	HealthStatus     string `json:"health_status"`
	InterfaceType    string `json:"interface_type"`
	FileSystem       string `json:"file_system,omitempty"`
	MountPoint       string `json:"mount_point,omitempty"`
	// DiskNumber is the OS's index for the disk: the Windows disk number,
	// N in macOS diskN, or the disk's position in lsblk's list on Linux.
	DiskNumber int `json:"disk_number"`
	// Partitions lists every partition on the disk, mounted or not. It is
	// always an array (never null) so the server can expand it directly.
	Partitions []DiskPartition `json:"partitions"`
}

// DiskPartition is one partition (or, on macOS, one APFS volume) of a disk.
// Field names match sentinel-ops' agent_disk_partitions columns one-to-one.
//
// It never carries a BitLocker recovery password: KeyProtectorID is the
// RecoveryPassword protector's id, which is not secret and is how the
// console links a partition to its escrowed key.
type DiskPartition struct {
	PartitionNumber int    `json:"partition_number"`
	PartitionType   string `json:"partition_type"`         // "EFI", "MSR", "Recovery", "Basic", or the platform's type name
	DriveLetter     string `json:"drive_letter,omitempty"` // bare letter, no colon: "C"
	MountPoint      string `json:"mount_point,omitempty"`
	VolumeLabel     string `json:"volume_label,omitempty"`
	VolumeGUID      string `json:"volume_guid,omitempty"`
	FileSystem      string `json:"file_system,omitempty"`
	SizeBytes       uint64 `json:"size_bytes"`
	FreeBytes       uint64 `json:"free_bytes,omitempty"`
	IsBoot          bool   `json:"is_boot"`   // holds the running OS
	IsSystem        bool   `json:"is_system"` // EFI / boot loader partition
	// EncryptionState is full, partial, none, encrypting, decrypting or
	// unknown. unknown means the agent couldn't tell, never "not encrypted".
	EncryptionState      string   `json:"encryption_state"`
	EncryptionPercentage *float64 `json:"encryption_percentage,omitempty"`
	EncryptionProvider   string   `json:"encryption_provider,omitempty"` // BitLocker | FileVault | LUKS
	EncryptionMethod     string   `json:"encryption_method,omitempty"`
	ProtectionStatus     string   `json:"protection_status,omitempty"` // on | off | unknown
	KeyProtectorID       string   `json:"key_protector_id,omitempty"`
	KeyProtectorTypes    []string `json:"key_protector_types,omitempty"`
}

type OSLastBootTime struct {
	Relative string `json:"relative"`
	DateTime string `json:"datetime"`
}

type OSInformation struct {
	OSName                  string         `json:"os_name"`
	OSVersion               string         `json:"os_version"`
	OSType                  string         `json:"os_type"`
	OSServicePack           string         `json:"os_service_pack"`
	Architecture            string         `json:"architecture"`
	OSPlatform              string         `json:"os_platform"`
	OSLocale                string         `json:"os_locale,omitempty"`
	OSLanguage              string         `json:"os_language,omitempty"`
	OSTimeZone              string         `json:"os_time_zone"`
	OSTimeZoneOffsetMinutes int            `json:"os_time_zone_offset_minutes"`
	OSLastBootTime          OSLastBootTime `json:"os_last_boot_time"`
	// Linux only, from /etc/os-release: ID, ID_LIKE and VERSION_ID (#608).
	OSReleaseID        string `json:"os_release_id,omitempty"`
	OSReleaseIDLike    string `json:"os_release_id_like,omitempty"`
	OSReleaseVersionID string `json:"os_release_version_id,omitempty"`
}

type RAMStick struct {
	Name             string `json:"name"`
	Capacity         uint64 `json:"capacity"`
	ArchitectureType string `json:"architecture_type"`
	Manufacturer     string `json:"manufacturer"`
	ClockSpeedMHz    int    `json:"clock_speed_mhz"`
	Serial           string `json:"serial,omitempty"`
	FormFactor       string `json:"form_factor,omitempty"`
	Slot             string `json:"slot,omitempty"`
}

// Board is the motherboard's identity (#611). Placeholder values ("Default
// string", "To Be Filled By O.E.M.", ...) are sent as "".
type Board struct {
	Manufacturer string `json:"manufacturer"`
	Product      string `json:"product"`
	Serial       string `json:"serial"`
}

// Battery is one internal battery (#611). Capacities are in mWh where the
// OS reports energy, or in mAh where it reports only charge (macOS, some
// Linux batteries); a zero value is unknown and left out. A placeholder
// serial is sent as "".
type Battery struct {
	Manufacturer          string `json:"manufacturer"`
	Serial                string `json:"serial"`
	Chemistry             string `json:"chemistry,omitempty"`
	DesignCapacityMWh     int64  `json:"design_capacity_mwh,omitempty"`
	FullChargeCapacityMWh int64  `json:"full_charge_capacity_mwh,omitempty"`
	DesignCapacityMAh     int64  `json:"design_capacity_mah,omitempty"`
	FullChargeCapacityMAh int64  `json:"full_charge_capacity_mah,omitempty"`
	CycleCount            int64  `json:"cycle_count,omitempty"`
}

type RAMInfo struct {
	TotalCapacity uint64     `json:"total_capacity"`
	RAMs          []RAMStick `json:"rams"`
}

type Display struct {
	Description  string `json:"description"`
	Manufacturer string `json:"manufacturer"`
	SerialNumber string `json:"serial"`
	// SerialSynthetic is true when the monitor reported no serial and
	// SerialNumber is a stand-in derived from something else (a hash of
	// the WMI instance name or EDID, or the laptop's serial for its
	// internal panel), so the console mustn't match it as a serial (#610).
	SerialSynthetic bool     `json:"serial_synthetic,omitempty"`
	Model           string   `json:"model"`
	Size            float64  `json:"display_size,omitempty"`
	RefreshRate     float64  `json:"refresh_rate,omitempty"`
	Year            int      `json:"year,omitempty"`
	MonitorType     []string `json:"monitorType,omitempty"`
	ConnectionType  string   `json:"connectionType,omitempty"`
	Resolution      string   `json:"resolution,omitempty"`
}

type GPU struct {
	Name          string `json:"name"`
	Manufacturer  string `json:"manufacturer"`
	Architecture  string `json:"architecture"`
	Chipset       string `json:"chipset"`
	DedicatedVRAM string `json:"dedicated_vram"`
	SharedVRAM    string `json:"shared_vram"`
	DriverVersion string `json:"driver_version"`
	DriverDate    string `json:"driver_date"`
	HardwareID    string `json:"hardware_id"`
	// SubsystemID is the PCI subsystem (board vendor and model) as
	// SSSSVVVV hex, the SUBSYS_ part of a Windows PNPDeviceID (#611).
	SubsystemID string `json:"subsystem_id,omitempty"`
	// Serial is the board serial from nvidia-smi; "" where the card has
	// none (consumer cards report 0) or it can't be read (#611).
	Serial        string `json:"serial,omitempty"`
	BIOSVersion   string `json:"bios_version,omitempty"`
	CurrentStatus string `json:"current_status"`
}

type IPv4Address struct {
	Address    string `json:"address"`
	Subnet     string `json:"subnet"`
	SubnetMask string `json:"subnet_mask"`
	// IsDHCP is nil (omitted) when the agent couldn't tell (#731).
	IsDHCP *bool `json:"is_dhcp,omitempty"`
}

type IPv6Address struct {
	Address   string `json:"address"`
	PrefixLen int    `json:"prefix_len"`
}

type WiFiInfo struct {
	SSID           string `json:"ssid"`
	SignalStrength int    `json:"signal_strength_dbm"`
	FrequencyBand  string `json:"frequency_band"`
}

type NetAdapter struct {
	InterfaceName  string        `json:"interface_name"`
	FriendlyName   string        `json:"friendly_name"`
	DeviceName     string        `json:"device_name,omitempty"`
	AdapterType    string        `json:"adapter_type"`
	Status         string        `json:"status"`
	IsConnected    bool          `json:"is_connected"`
	MACAddress     string        `json:"mac_address"`
	Manufacturer   string        `json:"manufacturer"`
	SpeedMbps      int64         `json:"speed_mbps"`
	IPv4Addresses  []IPv4Address `json:"ipv4_addresses,omitempty"`
	IPv6Addresses  []IPv6Address `json:"ipv6_addresses,omitempty"`
	DefaultGateway string        `json:"default_gateway,omitempty"`
	DNSServers     []string      `json:"dns_servers,omitempty"`
	WiFi           *WiFiInfo     `json:"wifi,omitempty"`
}

type AudioDevice struct {
	Description  string `json:"description"`
	Manufacturer string `json:"manufacturer"`
	Type         string `json:"type,omitempty"` // "input", "output", "input/output"
}

type PrintingResolution struct {
	HorizontalDPI int `json:"horizontal_dpi"`
	VerticalDPI   int `json:"vertical_dpi"`
}

type Printer struct {
	Description        string             `json:"description"`
	LocationType       string             `json:"location_type"`
	PrintingType       string             `json:"printing_type"`
	PrintingResolution PrintingResolution `json:"printing_resolution"`
	MarkingType        string             `json:"marking_type"`
}

type PeripheralDevice struct {
	Type         string `json:"type"`
	Description  string `json:"description"`
	Manufacturer string `json:"manufacturer"`
	Model        string `json:"model,omitempty"`
	SerialNumber string `json:"serial_number,omitempty"`
	// MACAddress is a Bluetooth device's address, which isn't a serial
	// (#611).
	MACAddress     string `json:"mac_address,omitempty"`
	VendorID       string `json:"vendor_id,omitempty"`
	ProductID      string `json:"product_id,omitempty"`
	Version        string `json:"version,omitempty"`
	Location       string `json:"location,omitempty"`
	ConnectionType string `json:"connection_type,omitempty"`
	IsBuiltIn      bool   `json:"is_built_in,omitempty"`
	Status         string `json:"status,omitempty"`
}

type UserWithGroup struct {
	Username string   `json:"username"`
	Groups   []string `json:"groups,omitempty"`
	UID      string   `json:"uid,omitempty"`
	GID      string   `json:"gid,omitempty"`
	HomeDir  string   `json:"home_dir,omitempty"`
	Shell    string   `json:"shell,omitempty"`

	// Compliance telemetry (#172); each is left out when it can't be read.
	// PasswordLastSet is ISO 8601 UTC.
	IsEnabled       *bool      `json:"is_enabled,omitempty"`
	LastLogon       *LastLogon `json:"last_logon,omitempty"`
	PasswordLastSet string     `json:"password_last_set,omitempty"`

	// IsBuiltin marks an account the OS creates (#223): on Windows the
	// built-in Administrator, Guest, DefaultAccount and WDAGUtilityAccount
	// (RIDs 500, 501, 503, 504), found by RID so a renamed one still counts.
	IsBuiltin bool `json:"is_builtin,omitempty"`
}

// UserIdentity is who administers and uses the device, beyond its local
// accounts (#223). A nil slice means it couldn't be read (sent as null); an
// empty one means there are none.
type UserIdentity struct {
	AdminMembers     []LocalAdminMember `json:"local_admin_members"`
	SignedInUsers    []SignedInUser     `json:"signed_in_users"`
	LastSignedInUser string             `json:"last_signed_in_user,omitempty"` // last interactive sign-in
	Join             *IdentityJoin      `json:"identity_join,omitempty"`
}

// LocalAdminMember is a member of the local administrators group: on
// Windows the Administrators group (S-1-5-32-544), on macOS admin, on Linux
// sudo, wheel and admin.
type LocalAdminMember struct {
	Name string `json:"name"` // "PC\alice", "CONTOSO\Domain Admins", "AzureAD\bob", "alice"
	SID  string `json:"sid,omitempty"`
	// Source is where the principal lives: "local", "domain" (Active
	// Directory or another directory service) or "entra" (Entra ID).
	Source string `json:"source"`
	// PrincipalClass is "user" or "group".
	PrincipalClass string `json:"principal_class"`
}

// SignedInUser is an interactive session.
type SignedInUser struct {
	Username string `json:"username"`
	Domain   string `json:"domain,omitempty"` // Windows: account domain, e.g. "AzureAD" or the computer name
	// Session is "console", "rdp" or "ssh"; "terminal" for a local terminal
	// on macOS/Linux.
	Session string `json:"session"`
	State   string `json:"state,omitempty"` // Windows: "active" or "disconnected"
	Since   string `json:"since,omitempty"` // sign-in time, ISO 8601 UTC
}

// IdentityJoin is the device's directory membership.
type IdentityJoin struct {
	Type       string `json:"type"` // "workgroup", "domain", "entra" or "hybrid"
	Domain     string `json:"domain,omitempty"`
	TenantID   string `json:"tenant_id,omitempty"`
	TenantName string `json:"tenant_name,omitempty"`
}

// SecurityInfo aggregates all collected security telemetry.
type SecurityInfo struct {
	AntivirusProducts []AntivirusProduct `json:"antivirus_products"`
	// FirewallEnabled is nil (omitted) when no firewall profile could be read.
	FirewallEnabled       *bool             `json:"firewall_enabled,omitempty"`
	FirewallProfiles      []FirewallProfile `json:"firewall_profiles"`
	CoreIsolation         CoreIsolationInfo `json:"core_isolation"`
	SecureBootEnabled     string            `json:"secure_boot_enabled"`
	ListeningPorts        []ListeningPort   `json:"listening_ports"`
	USBMassStorageEnabled string            `json:"usb_mass_storage_enabled"` // "enabled", "disabled", "unknown"

	// Category-Wise Security Modules (New)
	FirewallSecurity      FirewallSecurityInfo      `json:"firewall_security"`
	AntivirusProtection   AntivirusProtectionInfo   `json:"antivirus_protection"`
	EDRXDRDetection       EDRXDRDetectionInfo       `json:"edr_xdr_detection"`
	KernelHardening       KernelHardeningInfo       `json:"kernel_hardening"`
	DeviceEncryption      DeviceEncryptionInfo      `json:"device_encryption"`
	HardwareSecurity      HardwareSecurityInfo      `json:"hardware_security"`
	IdentityAccessControl IdentityAccessControlInfo `json:"identity_access_control"`
	NetworkExposureAccess NetworkExposureAccessInfo `json:"network_exposure_access"`
	PostureSummary        SecurityPostureSummary    `json:"posture_summary"`

	// Compliance telemetry (#172), defined by the "Compliance telemetry"
	// section of sentinel-ops docs/agent-ingestion.md. Every key is optional:
	// nil means the agent could not read it, and the key is left out so the
	// server shows the matching check as unknown rather than failing.
	ScreenLock          *ScreenLockInfo     `json:"screen_lock,omitempty"`
	PasswordPolicy      *PasswordPolicyInfo `json:"password_policy,omitempty"`
	AutoLoginEnabled    *bool               `json:"auto_login_enabled,omitempty"`
	GuestAccountEnabled *bool               `json:"guest_account_enabled,omitempty"`
	RemoteAccess        *RemoteAccessInfo   `json:"remote_access,omitempty"`
	Patching            *PatchingInfo       `json:"patching,omitempty"`
	AuditLogging        *AuditLoggingInfo   `json:"audit_logging,omitempty"`
	TimeSync            *TimeSyncInfo       `json:"time_sync,omitempty"`
	Backup              *BackupInfo         `json:"backup,omitempty"`

	// AutoRun and ApplicationControl (#178) follow the same rules.
	AutoRun            *AutoRunInfo            `json:"autorun,omitempty"`
	ApplicationControl *ApplicationControlInfo `json:"application_control,omitempty"`
}

// ScreenLockInfo describes the idle screen lock. IdleTimeoutSeconds is how
// long the device sits idle before it locks.
type ScreenLockInfo struct {
	Enabled               *bool `json:"enabled,omitempty"`
	IdleTimeoutSeconds    *int  `json:"idle_timeout_seconds,omitempty"`
	RequirePasswordOnWake *bool `json:"require_password_on_wake,omitempty"`
}

// PasswordPolicyInfo is the local account password policy. MaxAgeDays,
// History and LockoutThreshold use 0 for "none" (never expires, no history,
// never locks out).
type PasswordPolicyInfo struct {
	MinLength        *int  `json:"min_length,omitempty"`
	Complexity       *bool `json:"complexity,omitempty"`
	MaxAgeDays       *int  `json:"max_age_days,omitempty"`
	History          *int  `json:"history,omitempty"`
	LockoutThreshold *int  `json:"lockout_threshold,omitempty"`
}

// RemoteAccessInfo reports which remote-access services accept connections.
type RemoteAccessInfo struct {
	RDPEnabled           *bool `json:"rdp_enabled,omitempty"`
	RDPNLARequired       *bool `json:"rdp_nla_required,omitempty"`
	SMB1Enabled          *bool `json:"smb1_enabled,omitempty"`
	SSHEnabled           *bool `json:"ssh_enabled,omitempty"`
	ScreenSharingEnabled *bool `json:"screen_sharing_enabled,omitempty"`
}

// PatchingInfo reports OS update state. LastUpdateInstalledAt is ISO 8601
// UTC. MissingUpdates is a pointer so that "checked, none missing" ([]) and
// "could not check" (key left out) stay distinct.
type PatchingInfo struct {
	LastUpdateInstalledAt string           `json:"last_update_installed_at,omitempty"`
	PendingReboot         *bool            `json:"pending_reboot,omitempty"`
	AutoUpdateEnabled     *bool            `json:"auto_update_enabled,omitempty"`
	MissingUpdates        *[]MissingUpdate `json:"missing_updates,omitempty"`
}

// MissingUpdate is one available update that is not installed.
type MissingUpdate struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// AuditLoggingInfo reports whether security auditing is on and what it covers.
type AuditLoggingInfo struct {
	Enabled      *bool    `json:"enabled,omitempty"`
	Categories   []string `json:"categories,omitempty"`
	LogMaxSizeMB *int     `json:"log_max_size_mb,omitempty"`
}

// TimeSyncInfo reports network time synchronisation. OffsetMS is the clock's
// offset from the time source; it changes every reading, so the scheduler's
// change fingerprint ignores it. LastSuccessAt is when the clock was last
// synchronised, ISO 8601 UTC (Windows only); it is ignored as well.
type TimeSyncInfo struct {
	Enabled  *bool  `json:"enabled,omitempty"`
	Source   string `json:"source,omitempty"`
	OffsetMS *int64 `json:"offset_ms,omitempty"`

	LastSuccessAt string `json:"last_success_at,omitempty"`
}

// BackupInfo reports the backup product found on the device.
// LastSuccessAt is ISO 8601 UTC.
type BackupInfo struct {
	Product       string `json:"product,omitempty"`
	Enabled       *bool  `json:"enabled,omitempty"`
	LastSuccessAt string `json:"last_success_at,omitempty"`
}

// AutoRunInfo reports whether removable and network media can start
// programs on their own (AutoRun, autorun.inf) and whether Windows offers to
// open them (AutoPlay). Windows only.
type AutoRunInfo struct {
	AutoRunDisabled  *bool `json:"autorun_disabled,omitempty"`
	AutoPlayDisabled *bool `json:"autoplay_disabled,omitempty"`
}

// Application control products and modes reported in ApplicationControlInfo.
const (
	AppControlWDAC       = "WDAC"
	AppControlAppLocker  = "AppLocker"
	AppControlGatekeeper = "Gatekeeper"
	AppControlFapolicyd  = "fapolicyd"

	AppControlEnforced = "enforced"
	AppControlAudit    = "audit"
	AppControlOff      = "off"
)

// ApplicationControlInfo reports the strongest application allow-listing
// product on the device and its mode (enforced, audit or off).
type ApplicationControlInfo struct {
	Product string `json:"product"`
	Mode    string `json:"mode"`
}

// 1. Firewall Security
type FirewallSecurityInfo struct {
	FirewallState  string            `json:"firewall_state"` // "Enabled", "Disabled", "Partially Enabled", "Unknown"
	ActiveProfiles []string          `json:"active_profiles"`
	Profiles       []FirewallProfile `json:"profiles"`
	// NetworkProfiles is the firewall profile in force on each connected
	// network (Windows only).
	NetworkProfiles []NetworkFirewallProfile `json:"network_profiles,omitempty"`
}

// NetworkFirewallProfile is the Windows firewall profile a connected network
// uses.
type NetworkFirewallProfile struct {
	Interface string `json:"interface"`
	Profile   string `json:"profile"` // "Domain", "Private" or "Public"
}

// 2. Antivirus Protection
type AntivirusProtectionInfo struct {
	Products []AntivirusDetails `json:"products"`

	// Windows Specific Windows Defender / Endpoint Protection controls
	WindowsDefenderDetails *WindowsDefenderDetails `json:"windows_defender_details,omitempty"`

	// macOS Specific Built-in
	XProtectVersion string `json:"xprotect_version,omitempty"`
	MRTInstalled    bool   `json:"mrt_installed,omitempty"`
}

type AntivirusDetails struct {
	ProductName             string            `json:"product_name"`
	Vendor                  string            `json:"vendor"`
	Version                 string            `json:"version"`
	EngineVersion           string            `json:"engine_version,omitempty"`
	SignatureVersion        string            `json:"signature_version,omitempty"`
	RealTimeProtectionState string            `json:"real_time_protection_state"` // "Enabled", "Disabled", "Unknown"
	ServiceStatus           string            `json:"service_status"`             // "Running", "Stopped", "Disabled", "Unknown"
	UpdateStatus            string            `json:"update_status"`              // "Up to Date", "Out of Date", "Unknown"
	LastUpdateTime          string            `json:"last_update_time,omitempty"`
	ScanInfo                *SecurityScanInfo `json:"scan_info,omitempty"`
}

type WindowsDefenderDetails struct {
	RealTimeProtectionEnabled bool `json:"real_time_protection_enabled"`
	// SmartScreenEnabled is SmartScreen for apps and files after Group
	// Policy, MDM and Windows Security; nil (left out) when none is set.
	SmartScreenEnabled *bool `json:"smart_screen_enabled,omitempty"`
	// ControlledFolderAccess is true only in block mode; audit is not protection.
	// Left out when Get-MpPreference could not be read.
	ControlledFolderAccess *bool `json:"controlled_folder_access,omitempty"`
	// ControlledFolderAccessMode is off, block, audit, block_disk or
	// audit_disk; left out when Get-MpPreference could not be read.
	ControlledFolderAccessMode string `json:"controlled_folder_access_mode,omitempty"`
	TamperProtectionEnabled    *bool  `json:"tamper_protection_enabled,omitempty"` // left out when not reported
	// ASRRulesCount is the number of ASR rules in Block mode.
	ASRRulesCount        int               `json:"asr_rules_count"`
	ASRRulesAuditCount   int               `json:"asr_rules_audit_count,omitempty"`
	ASRRulesWarnCount    int               `json:"asr_rules_warn_count,omitempty"`
	SignatureLastUpdated string            `json:"signature_last_updated"`
	ScanInfo             *SecurityScanInfo `json:"scan_info,omitempty"`
}

type SecurityScanInfo struct {
	LastScanTime      string          `json:"last_scan_time"`      // Timestamp or "Unknown"
	ScanType          string          `json:"scan_type"`           // "Quick Scan", "Full Scan", "On-Access", "Unknown"
	ScanResult        string          `json:"scan_result"`         // "Clean", "Threats Detected", "Unknown"
	ScannedFilesCount int64           `json:"scanned_files_count"` // Files scanned if available, otherwise 0
	RecentThreats     []ThreatDetails `json:"recent_threats"`
}

type ThreatDetails struct {
	ThreatName    string `json:"threat_name"`
	Severity      string `json:"severity"` // "Low", "Medium", "High", "Critical", "Unknown"
	FilePath      string `json:"file_path"`
	ActionTaken   string `json:"action_taken"` // "Quarantined", "Removed", "Allowed", "Blocked", "Pending"
	DetectionTime string `json:"detection_time"`
}

// 3. EDR / XDR Detection
type EDRXDRDetectionInfo struct {
	Agents []EDRXDRAgentDetails `json:"agents"`

	// MDEOnboardingState is Microsoft Defender for Endpoint's onboarding
	// state on Windows: 1 onboarded, 0 not onboarded, nil (left out) when it
	// couldn't be read. The product is in Agents only when it is 1.
	MDEOnboardingState *int `json:"mde_onboarding_state,omitempty"`
}

type EDRXDRAgentDetails struct {
	AgentName              string `json:"agent_name"`
	Vendor                 string `json:"vendor"`
	AgentVersion           string `json:"agent_version"`
	SensorVersion          string `json:"sensor_version,omitempty"`
	ServiceStatus          string `json:"service_status"` // "Running", "Stopped", "Disabled", "Unknown"
	HealthStatus           string `json:"health_status"`  // "Healthy", "Unhealthy", "Unknown"
	LastCheckIn            string `json:"last_check_in,omitempty"`
	ConnectivityStatus     string `json:"connectivity_status"`      // "Connected", "Disconnected", "Unknown"
	TamperProtectionStatus string `json:"tamper_protection_status"` // "Enabled", "Disabled", "Unknown"

	// Section 9: Agent Health Flags
	Installed         bool `json:"installed"`
	Running           bool `json:"running"`
	Stopped           bool `json:"stopped"`
	Disabled          bool `json:"disabled"`
	Offline           bool `json:"offline"`
	Healthy           bool `json:"healthy"`
	Unhealthy         bool `json:"unhealthy"`
	Tampered          bool `json:"tampered"`
	CloudConnected    bool `json:"cloud_connected"`
	CloudDisconnected bool `json:"cloud_disconnected"`
}

// 4. Kernel & OS Hardening
type KernelHardeningInfo struct {
	MemoryIntegrityEnabled bool   `json:"memory_integrity_enabled"` // HVCI (Windows)
	VBSEnabled             bool   `json:"vbs_enabled"`              // VBS (Windows)
	SIPEnabled             string `json:"sip_enabled"`              // SIP (macOS)
	SELinuxMode            string `json:"se_linux_mode"`            // SELinux (Linux)
	AppArmorEnabled        bool   `json:"app_armor_enabled"`        // AppArmor (Linux)
	KernelLockdown         string `json:"kernel_lockdown"`          // Lockdown (Linux)
	USBMassStorageEnabled  string `json:"usb_mass_storage_enabled"` // USB storage blocking status
}

// 5. Device Encryption
type DeviceEncryptionInfo struct {
	EncryptionStatus        string `json:"encryption_status"`          // "Encrypted", "Unencrypted", "Partially Encrypted", "Unknown"
	ProtectionStatus        string `json:"protection_status"`          // "Enabled", "Disabled", "Unknown"
	RecoveryKeyBackupStatus string `json:"recovery_key_backup_status"` // "Backed Up", "Not Backed Up", "Unknown"
	EncryptionProvider      string `json:"encryption_provider"`        // "BitLocker", "FileVault", "LUKS", "None", "Unknown"
	// EncryptedDevices lists the LUKS devices, e.g. "nvme0n1p3" (Linux only).
	EncryptedDevices []string `json:"encrypted_devices,omitempty"`
}

// 6. Hardware Security
type HardwareSecurityInfo struct {
	TPMStatus            string `json:"tpm_status"`             // "Enabled", "Disabled", "Unsupported", "Unknown"
	TPMVersion           string `json:"tpm_version"`            // e.g. "2.0", "1.2", "None", "Unknown"
	SecureBootStatus     string `json:"secure_boot_status"`     // "Enabled", "Disabled", "Unsupported", "Unknown"
	SecureEnclaveStatus  string `json:"secure_enclave_status"`  // "Enabled", "Disabled", "Unsupported", "Unknown" (macOS)
	ActivationLockStatus string `json:"activation_lock_status"` // "Enabled", "Disabled", "Unsupported", "Unknown" (macOS)
}

// 7. Identity & Access Control
type IdentityAccessControlInfo struct {
	// Windows
	WindowsHelloStatus    string `json:"windows_hello_status,omitempty"`    // "Enabled", "Disabled", "Unknown"
	CredentialGuardStatus string `json:"credential_guard_status,omitempty"` // "Enabled", "Disabled", "Unknown"
	DeviceGuardStatus     string `json:"device_guard_status,omitempty"`     // "Enabled", "Disabled", "Unknown"
	UACStatus             string `json:"uac_status,omitempty"`              // "Enabled", "Disabled", "Unknown"

	// macOS
	SecureTokenStatus    string `json:"secure_token_status,omitempty"`    // "Enabled", "Disabled", "Unknown"
	BootstrapTokenStatus string `json:"bootstrap_token_status,omitempty"` // "Enabled", "Disabled", "Unknown"
	TouchIDStatus        string `json:"touch_id_status,omitempty"`        // "Enabled", "Disabled", "Unknown"

	// Linux
	SSHRootLogin    string `json:"ssh_root_login,omitempty"`    // "Enabled", "Disabled", "Unknown", "Not installed"
	SSHPasswordAuth string `json:"ssh_password_auth,omitempty"` // "Enabled", "Disabled", "Unknown", "Not installed"
	SudoPrivilege   string `json:"sudo_privilege,omitempty"`    // "Configured", "Misconfigured", "Disabled", "Unknown"

	// Patch & Update Compliance (New)
	PatchComplianceStatus  string `json:"patch_compliance_status"`                   // "Compliant", "Non-Compliant", "Unknown"
	CriticalKBsMissing     *int   `json:"critical_kbs_missing,omitempty"`            // Windows specific; nil (left out) when the update check failed
	RapidSecurityResponses string `json:"rapid_security_responses_status,omitempty"` // macOS specific ("Up to Date", "Out of Date", "Unknown")
	PendingSecurityPatches *int   `json:"pending_security_patches,omitempty"`        // Linux specific; nil (left out) when the update check failed
}

// 8. Network Exposure & Access
type NetworkExposureAccessInfo struct {
	TotalListeningPorts     int      `json:"total_listening_ports"`
	PubliclyBoundPorts      int      `json:"publicly_bound_ports"`
	ActiveNetworkServices   []string `json:"active_network_services"`
	RemoteAccessServices    []string `json:"remote_access_services"`
	OpenAdministrativePorts []uint16 `json:"open_administrative_ports"` // ports of RiskyServices, sorted

	// RiskyServices are the commonly attacked services (SMB, RDP, SSH,
	// databases, …) listening on a non-loopback address, one per socket,
	// with whether the host firewall lets them be reached (#221).
	RiskyServices []RiskyService `json:"risky_services"`

	// Linux Specific SSH
	SSHRootLoginStatus    string `json:"ssh_root_login_status,omitempty"`    // "Enabled", "Disabled", "Unknown", "Not installed"
	SSHPasswordAuthStatus string `json:"ssh_password_auth_status,omitempty"` // "Enabled", "Disabled", "Unknown", "Not installed"
	SSHKeyAuthStatus      string `json:"ssh_key_auth_status,omitempty"`      // "Enabled", "Disabled", "Unknown", "Not installed"
}

// RiskyService is a commonly attacked service listening on the network.
type RiskyService struct {
	Name        string `json:"name"` // "SMB", "RDP", "SSH", …
	Port        uint16 `json:"port"`
	Protocol    string `json:"protocol"` // "tcp" or "udp"
	Address     string `json:"address"`
	Scope       string `json:"scope"` // "all" (wildcard bind), "interface" or "unknown"
	ProcessName string `json:"process_name"`
	// Firewall is whether the host firewall lets inbound connections reach
	// it: "allowed", "blocked", "disabled" (no firewall filtering) or
	// "unknown".
	Firewall string `json:"firewall"`
	// ReachableProfiles are the active Windows firewall profiles that let
	// connections in (Windows only).
	ReachableProfiles []string `json:"reachable_profiles,omitempty"`
	// RemoteScope is the widest set of remote addresses an allow rule lets
	// in: "any", "local_subnet", "specific" or "unknown". "any" when the
	// firewall is "disabled"; empty unless Firewall is "allowed" or
	// "disabled" (#251).
	RemoteScope string `json:"remote_scope,omitempty"`
	// RemoteAddresses lists the allowed remote ranges when RemoteScope is
	// "specific" (at most 10), e.g. ["10.10.0.0/16", "Intranet"].
	RemoteAddresses []string `json:"remote_addresses,omitempty"`
	// OnPublicAddress: the socket is bound to a public unicast address (not
	// private, ULA, CGNAT, link-local or special-use), or it's a wildcard
	// socket and the host has one of a family it accepts; when the firewall
	// lets connections in only on some networks (Windows), on one of those.
	OnPublicAddress bool `json:"on_public_address,omitempty"`
}

// 9. Security Posture Summary
type SecurityPostureSummary struct {
	OverallScore             string   `json:"overall_score"`              // "Excellent", "Good", "Fair", "Poor"
	EndpointProtectionStatus string   `json:"endpoint_protection_status"` // "Protected", "At Risk", "Unknown"
	AntivirusHealth          string   `json:"antivirus_health"`           // "Healthy", "Unhealthy", "None"
	EDRXDRHealth             string   `json:"edr_xdr_health"`             // "Healthy", "Unhealthy", "None"
	FirewallStatus           string   `json:"firewall_status"`            // "Enabled", "Disabled", "Partially Enabled", "Unknown"
	EncryptionStatus         string   `json:"encryption_status"`          // "Encrypted", "Unencrypted", "Partially Encrypted"
	HardwareSecurityControls string   `json:"hardware_security_controls"` // "Strong", "Weak", "Unsupported"
	IdentitySecurityControls string   `json:"identity_security_controls"` // "Configured", "At Risk"
	NetworkExposureLevel     string   `json:"network_exposure_level"`     // "Low", "Medium", "High", "Critical"
	Recommendations          []string `json:"recommendations"`
}

// AntivirusProduct describes a single detected endpoint-protection product.
type AntivirusProduct struct {
	Name     string `json:"name"`
	Enabled  string `json:"enabled"`    // "enabled", "disabled", "unknown"
	UpToDate string `json:"up_to_date"` // "yes", "no", "unknown"
	Source   string `json:"source"`     // "SecurityCenter2", "service", "process", "bundle"
}

// FirewallProfile describes one firewall zone or policy profile.
type FirewallProfile struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// CoreIsolationInfo holds platform-hardening feature states.
// Fields irrelevant to the host platform are zero-valued.
type CoreIsolationInfo struct {
	MemoryIntegrityEnabled bool   `json:"memory_integrity_enabled"` // Windows: HVCI
	VBSEnabled             bool   `json:"vbs_enabled"`              // Windows: Virtualization-Based Security
	CredentialGuardEnabled bool   `json:"credential_guard_enabled"` // Windows: Credential Guard
	SIPEnabled             string `json:"sip_enabled"`              // macOS: System Integrity Protection
	SELinuxMode            string `json:"se_linux_mode"`            // Linux: "enforcing"/"permissive"/"disabled"/"unknown"
	AppArmorEnabled        bool   `json:"app_armor_enabled"`        // Linux: AppArmor
	KernelLockdown         string `json:"kernel_lockdown"`          // Linux: "none"/"integrity"/"confidentiality"/"unknown"
}

// ListeningPort describes a single port the host is listening on.
type ListeningPort struct {
	Protocol    string `json:"protocol"` // "tcp" or "udp"
	Port        uint16 `json:"port"`
	Address     string `json:"address"`      // bound address, e.g. "0.0.0.0" or "127.0.0.1"
	ProcessName string `json:"process_name"` // best-effort; empty if lookup fails
	ProcessID   int32  `json:"process_id"`
	// Exposure is what the host firewall does with connections to the port.
	// nil for a loopback socket (#750).
	Exposure *PortExposure `json:"exposure,omitempty"`
	// PublishedBy is "docker" for a container's port that Docker publishes.
	// It may have no listening process (#749).
	PublishedBy string `json:"published_by,omitempty"`

	// V6Only marks an entry on "::" known to take no IPv4 connections, and
	// ProcessPath is the executable. Used to work out Exposure; not sent.
	V6Only      bool   `json:"-"`
	ProcessPath string `json:"-"`
}

// PortExposure is the host firewall's verdict on a port for each address
// family its socket accepts; nil for one it doesn't.
type PortExposure struct {
	IPv4 *FamilyExposure `json:"ipv4,omitempty"`
	IPv6 *FamilyExposure `json:"ipv6,omitempty"`
}

// FamilyExposure is a port's verdict for one address family. The fields mean
// what they mean in RiskyService.
type FamilyExposure struct {
	Firewall          string   `json:"firewall"`
	ReachableProfiles []string `json:"reachable_profiles,omitempty"`
	RemoteScope       string   `json:"remote_scope,omitempty"`
	RemoteAddresses   []string `json:"remote_addresses,omitempty"`
	// Public: the firewall lets connections in, and the socket is on a
	// public address of this family.
	Public bool `json:"public"`
	// Reason is why Firewall is "unknown": "unsupported_rule",
	// "rules_unreadable", "per_app_firewall" or "third_party_firewall".
	Reason string `json:"reason,omitempty"`
}

// MDMInfo is a device's MDM enrollment state (contract v1 "mdm" block,
// SentinelGo#348). Fields the agent couldn't determine are null.
type MDMInfo struct {
	Enrolled     bool `json:"enrolled"`
	UserApproved bool `json:"user_approved"`
	// EnrollmentType is "ade" (Automated Device Enrollment), "profile"
	// (an enrollment profile the user installed), "none" or "unknown".
	EnrollmentType string `json:"enrollment_type"`
	Supervised     *bool  `json:"supervised"`
	// ServerURLHost is the host of the MDM the device is enrolled in, never
	// the full URL (it may carry tokens).
	ServerURLHost string `json:"server_url_host,omitempty"`
	// IsOurServer is true when ServerURLHost is this deployment's MDM host
	// (config mdm_host). False when the host isn't configured.
	IsOurServer bool `json:"is_our_server"`
	// ADEAssigned is true when Apple Business Manager assigns the device to
	// an MDM server; ADEServerHost is that server's host.
	ADEAssigned            *bool       `json:"ade_assigned"`
	ADEServerHost          string      `json:"ade_server_host,omitempty"`
	BootstrapTokenEscrowed *bool       `json:"bootstrap_token_escrowed"`
	Identity               MDMIdentity `json:"identity"`
	// ManagedSettings lists the settings an installed configuration profile
	// enforces ("firewall", "screen_lock", …), so the console stops offering
	// agent-side switches for them (#353). ProfilePayloadTypes are the raw
	// payload types of the installed profiles, sorted, de-duplicated.
	ManagedSettings     []string `json:"managed_settings,omitempty"`
	ProfilePayloadTypes []string `json:"profile_payload_types,omitempty"`
	// Grants are permissions the agent holds, typically granted by a profile.
	Grants MDMGrants `json:"grants"`
	// Agent is the running agent's own code signature and Full Disk Access
	// state, macOS only (#339): the server builds the Full Disk Access
	// grant (PPPC) from it (Compliance-OS#530). Nil on Windows and Linux.
	Agent *MDMAgent `json:"agent,omitempty"`

	// Windows (#355). The device's domain/Entra join is in identity_join.
	// Eligible is false on editions and configurations that can't enroll
	// (IneligibleReason: home_edition, server or policy_blocked).
	Eligible         *bool  `json:"eligible,omitempty"`
	IneligibleReason string `json:"ineligible_reason,omitempty"`
	Edition          string `json:"edition,omitempty"`
	// Enrollments are the device's active MDM enrollments.
	Enrollments []MDMEnrollment `json:"enrollments,omitempty"`
	// OtherMDM is the host (or provider) of an MDM other than ours that the
	// device is enrolled in, when mdm_host is known.
	OtherMDM string `json:"other_mdm,omitempty"`
	// MDMPolicyAreas are the Policy CSP areas (e.g. "Autoplay", "DeviceLock")
	// with a setting an MDM enrollment currently enforces (#359); the mapped
	// setting names are in ManagedSettings.
	MDMPolicyAreas []string `json:"mdm_policy_areas,omitempty"`

	CollectedAt time.Time `json:"collected_at"`
}

// MDMEnrollment is one MDM enrollment of a Windows device.
type MDMEnrollment struct {
	ID         string `json:"id"` // the enrollment's GUID
	ProviderID string `json:"provider_id,omitempty"`
	ServerHost string `json:"server_host,omitempty"`
	// Type is "mdm_only", "entra_auto" or "other:<n>".
	Type  string `json:"type"`
	State string `json:"state"`
	UPN   string `json:"upn,omitempty"`
}

// MDMGrants are permissions the agent holds on the device. nil means unknown.
type MDMGrants struct {
	// FullDiskAccess is true when the agent can read TCC-protected files,
	// which on macOS needs Full Disk Access even as root.
	FullDiskAccess *bool `json:"full_disk_access"`
}

// MDMAgent is the agent's own code identity and Full Disk Access state
// (macOS, #339).
type MDMAgent struct {
	// CodeSignature is nil when the agent couldn't read its own signature.
	CodeSignature *AgentCodeSignature `json:"code_signature"`
	// FullDiskAccess is "granted", "denied" or "unknown", checked on every
	// inventory (the same check as Grants.FullDiskAccess).
	FullDiskAccess string `json:"full_disk_access"`
	// Layout is "bundle" when the agent runs from SentinelGo.app (#693), the
	// only way it can hold the Endpoint Security entitlement, else "bare".
	Layout string `json:"layout"`
	// BundleValid is whether the bundle's signature verifies (the binary
	// fits the frame: Info.plist, provisioning profile); null when bare or
	// when it couldn't be checked.
	BundleValid *bool `json:"bundle_valid"`
	// ProfileExpires is when the bundle's provisioning profile expires
	// (RFC 3339, UTC); after that macOS stops honouring the entitlement.
	// Null when bare or unreadable.
	ProfileExpires *string `json:"profile_expires"`
}

// AgentCodeSignature is the running agent's code signature, as macOS's
// Security framework reports it for the process itself.
type AgentCodeSignature struct {
	// Path is the app bundle when the agent runs from one
	// (…/SentinelGo.app/Contents/MacOS/sentinelgo), else the executable.
	Path string `json:"path"`
	// Identifier is the signing identifier (the bundle ID for a bundle);
	// null when unsigned.
	Identifier *string `json:"identifier"`
	// TeamID is the Apple team ID, null unless Signature is developer_id.
	TeamID *string `json:"team_id"`
	// Signature is "developer_id", "adhoc" (including the Go linker's
	// signature on Apple silicon), "unsigned", or "other" (signed with an
	// Apple-issued certificate that isn't Developer ID, e.g. Apple
	// Development).
	Signature string `json:"signature"`
	// DesignatedRequirement is the code's designated requirement as text
	// (`codesign -d -r-`); null when unsigned.
	DesignatedRequirement *string `json:"designated_requirement"`
}

// MDMIdentity holds the identifiers the backend links an MDM device to an
// agent with. A Mac's MDM UDID is its provisioning UDID or its hardware
// UUID, which differ on Apple silicon; which one the MDM client sends isn't
// settled (Compliance-OS#1068), so the backend matches either, then the
// serial number.
type MDMIdentity struct {
	Serial           string `json:"serial,omitempty"`
	ProvisioningUDID string `json:"provisioning_udid,omitempty"`
	HardwareUUID     string `json:"hardware_uuid,omitempty"`
	// Windows: the OMA-DM device ID the MDM client uses (set once enrolled)
	// and the SMBIOS system UUID.
	OMADMDeviceID string `json:"omadm_device_id,omitempty"`
	SMBIOSUUID    string `json:"smbios_uuid,omitempty"`
}
