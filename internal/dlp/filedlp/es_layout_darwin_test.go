package filedlp

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestESLayout checks every struct offset and constant es_darwin.go reads
// against the SDK's own headers: the agent has no cgo, so nothing else ties
// them together, and a wrong offset reads garbage out of a kernel message.
// clang is a test tool here only; it compiles the asserts, nothing is built.
func TestESLayout(t *testing.T) {
	clang, err := exec.LookPath("xcrun")
	if err != nil {
		t.Skip("no Xcode command line tools")
	}
	asserts := []struct {
		expr string
		want int
	}{
		{"offsetof(es_message_t, deadline)", esMsgDeadline},
		{"offsetof(es_message_t, process)", esMsgProcess},
		{"offsetof(es_message_t, action_type)", esMsgActionType},
		{"offsetof(es_message_t, event_type)", esMsgEventType},
		{"offsetof(es_message_t, event)", esMsgEvent},
		{"offsetof(es_process_t, audit_token)", 0},
		{"offsetof(es_process_t, is_platform_binary)", esProcIsPlatform},
		{"offsetof(es_process_t, executable)", esProcExecutable},
		{"offsetof(es_file_t, path)", esFilePath},
		{"offsetof(es_file_t, path_truncated)", esFileTruncated},
		{"offsetof(es_file_t, stat)", esFileStat},
		{"offsetof(struct stat, st_dev)", 0},
		{"sizeof(((struct stat *)0)->st_dev)", 4},
		{"offsetof(struct stat, st_ino)", 8},
		{"offsetof(es_string_token_t, length)", esTokLength},
		{"offsetof(es_string_token_t, data)", esTokData},
		{"offsetof(es_event_create_t, destination_type)", esCreateDestType},
		{"offsetof(es_event_create_t, destination.existing_file)", esCreateFile},
		{"offsetof(es_event_create_t, destination.new_path.dir)", esCreateFile},
		{"offsetof(es_event_create_t, destination.new_path.filename)", esCreateFilename},
		{"offsetof(es_event_copyfile_t, source)", esCopySource},
		{"offsetof(es_event_copyfile_t, target_file)", esCopyTargetFile},
		{"offsetof(es_event_copyfile_t, target_dir)", esCopyTargetDir},
		{"offsetof(es_event_copyfile_t, target_name)", esCopyTargetName},
		{"ES_EVENT_TYPE_AUTH_CREATE", esEventAuthCreate},
		{"ES_EVENT_TYPE_AUTH_COPYFILE", esEventAuthCopyfile},
		{"ES_ACTION_TYPE_AUTH", esActionAuth},
		{"ES_AUTH_RESULT_ALLOW", esAuthAllow},
		{"ES_AUTH_RESULT_DENY", esAuthDeny},
		{"ES_RETURN_SUCCESS", esReturnSuccess},
		{"ES_RESPOND_RESULT_SUCCESS", esRespondSuccess},
		{"ES_MUTE_PATH_TYPE_LITERAL", esMutePathLiteral},
		{"ES_MUTE_PATH_TYPE_TARGET_PREFIX", esMutePathTargetPrefix},
		{"ES_MUTE_INVERSION_TYPE_TARGET_PATH", esMuteInvertTargetPaths},
		{"ES_DESTINATION_TYPE_EXISTING_FILE", esDestExistingFile},
		{"ES_DESTINATION_TYPE_NEW_PATH", esDestNewPath},
		{"ES_NEW_CLIENT_RESULT_SUCCESS", esNewClientSuccess},
		{"ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED", esNewClientNotEntitle},
		{"ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED", esNewClientNotPermit},
		{"ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED", esNewClientNotPriv},
		{"ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS", esNewClientTooMany},
		{"PROC_PIDLISTFDS", procPidListFDs},
		{"PROC_PIDFDVNODEPATHINFO", procPidFDVnodePathInfo},
		{"PROX_FDTYPE_VNODE", proxFDTypeVnode},
		{"sizeof(struct proc_fdinfo)", procFDInfoSize},
		{"offsetof(struct proc_fdinfo, proc_fdtype)", 4},
		{"sizeof(struct vnode_fdinfowithpath)", vnodeFDInfoPathSize},
		{"offsetof(struct vnode_fdinfowithpath, pfi.fi_openflags)", vnodeOpenFlags},
		{"offsetof(struct vnode_fdinfowithpath, pvip.vip_vi.vi_stat.vst_dev)", vnodeStatDev},
		{"offsetof(struct vnode_fdinfowithpath, pvip.vip_vi.vi_stat.vst_mode)", vnodeStatMode},
		{"offsetof(struct vnode_fdinfowithpath, pvip.vip_vi.vi_stat.vst_ino)", vnodeStatIno},
		{"offsetof(struct vnode_fdinfowithpath, pvip.vip_path)", vnodePath},
	}
	var src strings.Builder
	src.WriteString("#include <EndpointSecurity/EndpointSecurity.h>\n#include <libproc.h>\n#include <sys/proc_info.h>\n#include <sys/stat.h>\n#include <stddef.h>\n")
	// audit_token_t is 8 uint32: val[3] the real uid, val[5] the pid.
	fmt.Fprintf(&src, "_Static_assert(offsetof(es_process_t, audit_token) + 3*sizeof(uint32_t) == %d, \"ruid\");\n", esProcRUID)
	fmt.Fprintf(&src, "_Static_assert(offsetof(es_process_t, audit_token) + 5*sizeof(uint32_t) == %d, \"pid\");\n", esProcPID)
	fmt.Fprintf(&src, "_Static_assert(sizeof(audit_token_t) == 32, \"audit_token_t\");\n")
	fmt.Fprintf(&src, "#ifdef FREAD\n_Static_assert(FREAD == %d, \"FREAD\");\n#endif\n", procFRead)
	for i, a := range asserts {
		fmt.Fprintf(&src, "_Static_assert((%s) == %d, \"%d: %s\");\n", a.expr, a.want, i, a.expr)
	}
	file := filepath.Join(t.TempDir(), "layout.c")
	if err := os.WriteFile(file, []byte(src.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(clang, "clang", "-fsyntax-only", "-fblocks", "-Wno-everything", file).CombinedOutput() // #nosec G204 -- a test
	if err != nil {
		t.Fatalf("the Endpoint Security layout doesn't match the SDK:\n%s", out)
	}
}
