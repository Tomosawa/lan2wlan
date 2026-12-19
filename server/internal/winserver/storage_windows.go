package winserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ControlService = "Lan2WlanControl"
	RelayService   = "Lan2WlanRelay"
	maxSettings    = 2 * (MaxPEM*4/3 + 4096)
	rootACL        = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
)

func Root() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "lan2wlan Server"), nil
}

func EnsureRoot(root string) error {
	return ensureDirectory(root, rootACL)
}

func ensureDirectory(path, sddl string) error {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs := windows.SecurityAttributes{SecurityDescriptor: descriptor}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	err = windows.CreateDirectory(name, &attrs)
	runtime.KeepAlive(descriptor)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return &os.PathError{Op: "create private server directory", Path: path, Err: err}
	}
	flags, err := windows.GetFileAttributes(name)
	if err != nil {
		return err
	}
	if flags&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || flags&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("server directory is not a plain directory: %s", path)
	}
	applied, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	// Windows can mark the ACL auto-inherited even though it is protected.
	if strings.Replace(applied.String(), "D:PAI", "D:P", 1) != descriptor.String() {
		return fmt.Errorf("unexpected owner or permissions on %s", path)
	}
	return nil
}

func PrepareDirectories(root string) error {
	control, _, _, err := windows.LookupSID("", `NT SERVICE\`+ControlService)
	if err != nil {
		return err
	}
	relay, _, _, err := windows.LookupSID("", `NT SERVICE\`+RelayService)
	if err != nil {
		return err
	}
	controlRead := "(A;OICI;0x1200a9;;;" + control.String() + ")"
	relayRead := "(A;OICI;0x1200a9;;;" + relay.String() + ")"
	controlModify := "(A;OICI;0x1301bf;;;" + control.String() + ")"
	for _, dir := range []struct{ name, sddl string }{
		{"config", rootACL + controlRead + relayRead},
		{"control", rootACL + controlRead},
		{"relay", rootACL + relayRead},
		{"data", rootACL + controlModify},
	} {
		if err := ensureDirectory(filepath.Join(root, dir.name), dir.sddl); err != nil {
			return err
		}
	}
	return nil
}

// Lock fences the complete settings activation and rollback across management
// processes. Competing operations fail immediately. The owner holds it across
// bounded SCM transitions and readiness probes to keep both roles on one revision.
func Lock(root string) (func(), error) {
	path, err := windows.UTF16PtrFromString(filepath.Join(root, "maintenance.lock"))
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return nil, errors.New("another server management operation is in progress")
	}
	if err != nil {
		return nil, err
	}
	return func() { _ = windows.CloseHandle(h) }, nil
}

func settingsPath(root string) string {
	return filepath.Join(root, "config", "settings.json")
}

func ReadConfig(root string) (Config, error) {
	var cfg Config
	if err := ReadJSON(settingsPath(root), &cfg); err != nil {
		return Config{}, err
	}
	return cfg, cfg.Validate()
}

func WriteConfig(root string, cfg Config) error {
	return WriteJSON(settingsPath(root), cfg)
}

func ReadJSON(path string, value any) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return Decode(file, maxSettings, value)
}

func Decode(source io.Reader, limit int64, value any) error {
	data, err := io.ReadAll(io.LimitReader(source, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return errors.New("configuration exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected data after configuration")
	}
	return nil
}

func WriteJSON(path string, value any) error {
	contents, err := json.Marshal(value)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".settings-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(contents)
	err = errors.Join(writeErr, tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	from, err := windows.UTF16PtrFromString(tmp.Name())
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
