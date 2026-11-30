package agentuninstall

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
)

var procMsiEnumRelatedProducts = windows.NewLazySystemDLL("msi.dll").NewProc("MsiEnumRelatedProductsW")

// Detect finds how the agent was installed: an MSI (found by its
// UpgradeCode), or else install.bat's SentinelGo service.
func Detect() (Install, error) {
	for _, uc := range UpgradeCodes {
		if pc, err := relatedProduct(uc); err == nil && pc != "" {
			return Install{Method: MethodMSI, ProductCode: pc}, nil
		}
	}
	m, err := mgr.Connect()
	if err != nil {
		return Install{}, fmt.Errorf("can't tell how the agent was installed: service manager: %w", err)
	}
	defer func() { _ = m.Disconnect() }()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return Install{}, fmt.Errorf("can't tell how the agent was installed: no MSI product and no %s service: %w", ServiceName, err)
	}
	_ = s.Close()
	return Install{Method: MethodWindowsService}, nil
}

// relatedProduct returns the ProductCode installed under upgradeCode, from
// MsiEnumRelatedProductsW, or the Installer's registry key if that fails.
func relatedProduct(upgradeCode string) (string, error) {
	pc, err := msiEnumRelated(upgradeCode)
	if err == nil {
		return pc, nil
	}
	return registryRelated(upgradeCode)
}

func msiEnumRelated(upgradeCode string) (string, error) {
	if err := procMsiEnumRelatedProducts.Find(); err != nil {
		return "", err
	}
	uc, err := windows.UTF16PtrFromString(upgradeCode)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 39) // a GUID in braces and the NUL
	r, _, _ := procMsiEnumRelatedProducts.Call(uintptr(unsafe.Pointer(uc)), 0, 0, uintptr(unsafe.Pointer(&buf[0])))
	switch windows.Errno(r) {
	case windows.ERROR_SUCCESS:
		return windows.UTF16ToString(buf), nil
	case windows.ERROR_NO_MORE_ITEMS:
		return "", nil
	default:
		return "", fmt.Errorf("MsiEnumRelatedProductsW: %w", windows.Errno(r))
	}
}

// registryRelated reads HKLM\SOFTWARE\Classes\Installer\UpgradeCodes\<packed
// upgrade code>, whose value names are the packed ProductCodes.
func registryRelated(upgradeCode string) (string, error) {
	packed, err := PackGUID(upgradeCode)
	if err != nil {
		return "", err
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Classes\Installer\UpgradeCodes\`+packed, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = k.Close() }()
	names, err := k.ReadValueNames(0)
	if err != nil {
		return "", err
	}
	for _, n := range names {
		if pc, err := UnpackGUID(n); err == nil {
			return pc, nil
		}
	}
	return "", nil
}
