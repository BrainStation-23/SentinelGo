package security

import (
	"log"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	rpcrt4                        = windows.NewLazySystemDLL("rpcrt4.dll")
	procRpcMgmtEpEltInqBegin      = rpcrt4.NewProc("RpcMgmtEpEltInqBegin")
	procRpcMgmtEpEltInqNext       = rpcrt4.NewProc("RpcMgmtEpEltInqNextW")
	procRpcMgmtEpEltInqDone       = rpcrt4.NewProc("RpcMgmtEpEltInqDone")
	procRpcBindingToStringBinding = rpcrt4.NewProc("RpcBindingToStringBindingW")
	procRpcBindingFree            = rpcrt4.NewProc("RpcBindingFree")
	procRpcStringFree             = rpcrt4.NewProc("RpcStringFreeW")
)

// rpcInterfaceID is RPC_IF_ID.
type rpcInterfaceID struct {
	uuid         windows.GUID
	major, minor uint16
}

const (
	rpcAllEndpoints  = 0    // RPC_C_EP_ALL_ELTS
	rpcNoMoreEntries = 1772 // RPC_X_NO_MORE_ENTRIES
	maxRPCEndpoints  = 20000
)

// registeredRPCPorts lists the TCP ports registered with this host's RPC
// endpoint mapper, which a firewall rule for local port "RPC" opens. nil when
// they can't be listed.
func registeredRPCPorts() map[uint16]bool {
	if err := rpcrt4.Load(); err != nil {
		return nil
	}
	var inquiry uintptr
	if status, _, _ := procRpcMgmtEpEltInqBegin.Call(0, rpcAllEndpoints, 0, 0, 0, uintptr(unsafe.Pointer(&inquiry))); status != 0 {
		log.Printf("security: RPC endpoint mapper: status %d", status)
		return nil
	}
	defer func() { _, _, _ = procRpcMgmtEpEltInqDone.Call(uintptr(unsafe.Pointer(&inquiry))) }()
	ports := map[uint16]bool{}
	for range maxRPCEndpoints {
		var id rpcInterfaceID
		var binding uintptr
		status, _, _ := procRpcMgmtEpEltInqNext.Call(inquiry, uintptr(unsafe.Pointer(&id)), uintptr(unsafe.Pointer(&binding)), 0, 0)
		switch status {
		case 0:
		case rpcNoMoreEntries:
			return ports
		default:
			log.Printf("security: RPC endpoint mapper: status %d", status)
			return nil
		}
		if port, ok := rpcTCPPort(rpcBindingString(binding)); ok {
			ports[port] = true
		}
		_, _, _ = procRpcBindingFree.Call(uintptr(unsafe.Pointer(&binding)))
	}
	return nil
}

func rpcBindingString(binding uintptr) string {
	var s *uint16
	if status, _, _ := procRpcBindingToStringBinding.Call(binding, uintptr(unsafe.Pointer(&s))); status != 0 {
		return ""
	}
	defer func() { _, _, _ = procRpcStringFree.Call(uintptr(unsafe.Pointer(&s))) }()
	return windows.UTF16PtrToString(s)
}
