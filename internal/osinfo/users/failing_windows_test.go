package users

import "testing"

// Failing commands must send no accounts, and no admin list (#734).
func TestUsers_CommandsFail(t *testing.T) {
	stubWindows(t, "", "")
	if got := getLocalUsers(); got != nil {
		t.Errorf("getLocalUsers() = %+v, want nil", got)
	}
}
