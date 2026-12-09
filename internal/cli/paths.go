package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func workspaceRoot() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	if realCwd, err := filepath.EvalSymlinks(absCwd); err == nil {
		return realCwd, nil
	}
	return absCwd, nil
}

func isWithinDir(baseDir, targetPath string) bool {
	rel, err := filepath.Rel(baseDir, targetPath)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func resolveSafeWorkspaceDir(rawDir string, allowExternal bool) (string, error) {
	trimmed := strings.TrimSpace(rawDir)
	if trimmed == "" {
		return "", errors.New("directory path must not be empty")
	}
	absDir, err := filepath.Abs(filepath.Clean(trimmed))
	if err != nil {
		return "", fmt.Errorf("resolve directory %q: %w", rawDir, err)
	}
	info, err := os.Lstat(absDir)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing symlink directory %q", rawDir)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%q is not a directory", rawDir)
	}
	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return "", err
	}
	if !allowExternal {
		ws, err := workspaceRoot()
		if err != nil {
			return "", err
		}
		if !isWithinDir(ws, realDir) {
			return "", fmt.Errorf("directory %q escapes working directory (pass --allow-external-paths to override)", rawDir)
		}
	}
	return realDir, nil
}

func resolveSafeInputPath(rawPath string, allowExternal bool) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", errors.New("file path must not be empty")
	}
	absPath, err := filepath.Abs(filepath.Clean(trimmed))
	if err != nil {
		return "", fmt.Errorf("resolve path %q: %w", rawPath, err)
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing symlink input path %q", rawPath)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("refusing non-regular file %q", rawPath)
	}
	realPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return "", err
	}
	if !allowExternal {
		ws, err := workspaceRoot()
		if err != nil {
			return "", err
		}
		if !isWithinDir(ws, realPath) {
			return "", fmt.Errorf("input path %q escapes working directory (pass --allow-external-paths to override)", rawPath)
		}
	}
	return realPath, nil
}

func resolveSafeOutputPath(rawPath string, allowExternal bool) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", errors.New("output path must not be empty")
	}
	absPath, err := filepath.Abs(filepath.Clean(trimmed))
	if err != nil {
		return "", fmt.Errorf("resolve output path %q: %w", rawPath, err)
	}
	parentDir := filepath.Dir(absPath)
	realParent, err := filepath.EvalSymlinks(parentDir)
	if err != nil {
		return "", fmt.Errorf("output parent directory %q: %w", parentDir, err)
	}
	target := filepath.Join(realParent, filepath.Base(absPath))

	if !allowExternal {
		ws, err := workspaceRoot()
		if err != nil {
			return "", err
		}
		if !isWithinDir(ws, target) {
			return "", fmt.Errorf("output path %q escapes working directory (pass --allow-external-paths to override)", rawPath)
		}
	}

	if info, statErr := os.Lstat(target); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing to overwrite symlink %q", rawPath)
		}
		if info.IsDir() {
			return "", fmt.Errorf("output path %q is a directory", rawPath)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", statErr
	}

	return target, nil
}

func readBoundedFile(safePath string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(safePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular file %q", safePath)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file size exceeds %d byte limit", maxBytes)
	}
	return data, nil
}

func writeFileAtomic(safePath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(safePath)
	tmp, err := os.CreateTemp(dir, ".libsentra-out-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, safePath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
