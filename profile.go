package main

import (
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// profil: görünen ad, profil resmi ve kendi parolasını değiştirme (admin yetkisi gerekmez,
// yalnızca oturum sahibi kendi hesabını düzenleyebilir).

const maxAvatarBytes = 2 << 20 // 2 MB

var avatarMime = map[string]string{
	"image/png":  ".png",
	"image/jpeg": ".jpg",
	"image/jpg":  ".jpg",
	"image/gif":  ".gif",
	"image/webp": ".webp",
}

var dataURLRe = regexp.MustCompile(`^data:([a-zA-Z0-9/+.\-]+);base64,(.+)$`)

func (s *Server) meUpdate(w http.ResponseWriter, r *http.Request, me *User) {
	var in struct{ DisplayName, CurrentPassword, NewPassword string }
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	st := s.app.st
	st.mu.Lock()
	defer st.mu.Unlock()
	u := st.findUser(me.Name)
	if u == nil {
		errOut(w, 404, "kullanıcı yok")
		return
	}
	if len(in.DisplayName) > 80 {
		errOut(w, 400, "görünen ad çok uzun")
		return
	}
	u.DisplayName = strings.TrimSpace(in.DisplayName)
	if in.NewPassword != "" {
		if u.Source == "ad" {
			errOut(w, 400, "AD hesapları için parola burada değiştirilemez")
			return
		}
		if !CheckPassword(u.Hash, in.CurrentPassword) {
			errOut(w, 400, "mevcut parola yanlış")
			return
		}
		if msg := checkPasswordPolicyCfg(in.NewPassword, st.D.Settings.Auth); msg != "" {
			errOut(w, 400, msg)
			return
		}
		u.Hash = HashPassword(in.NewPassword)
		u.PasswordChanged = nowISO()
	}
	st.saveLocked()
	jsonOut(w, 200, map[string]any{"ok": true})
}

// meAvatar: profil resmini data URL (data:image/png;base64,...) olarak alır, doğrular ve
// data klasörü altındaki avatars/ içine yazar. Yalnızca oturum sahibinin kendi resmi değişir.
func (s *Server) meAvatar(w http.ResponseWriter, r *http.Request, me *User) {
	var in struct{ DataURL string }
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if in.DataURL == "" {
		st := s.app.st
		st.mu.Lock()
		u := st.findUser(me.Name)
		old := ""
		if u != nil {
			old, u.Avatar = u.Avatar, ""
			st.saveLocked()
		}
		st.mu.Unlock()
		if old != "" {
			os.Remove(filepath.Join(s.app.st.dir, "avatars", old))
		}
		jsonOut(w, 200, map[string]any{"ok": true})
		return
	}
	if len(in.DataURL) > maxAvatarBytes*2 {
		errOut(w, 400, "resim çok büyük (en fazla 2 MB)")
		return
	}
	mm := dataURLRe.FindStringSubmatch(in.DataURL)
	if mm == nil {
		errOut(w, 400, "geçersiz resim verisi")
		return
	}
	ext, ok := avatarMime[strings.ToLower(mm[1])]
	if !ok {
		errOut(w, 400, "yalnızca PNG, JPEG, GIF veya WEBP kabul edilir")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(mm[2])
	if err != nil || len(raw) == 0 || len(raw) > maxAvatarBytes {
		errOut(w, 400, "resim çözümlenemedi veya 2 MB sınırını aşıyor")
		return
	}
	dir := filepath.Join(s.app.st.dir, "avatars")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		errOut(w, 500, "resim klasörü oluşturulamadı")
		return
	}
	fname := safeFileName(me.Name) + ext
	if err := os.WriteFile(filepath.Join(dir, fname), raw, 0o600); err != nil {
		errOut(w, 500, "resim kaydedilemedi")
		return
	}
	st := s.app.st
	st.mu.Lock()
	u := st.findUser(me.Name)
	var old string
	if u != nil {
		if u.Avatar != "" && u.Avatar != fname {
			old = u.Avatar
		}
		u.Avatar = fname
		st.saveLocked()
	}
	st.mu.Unlock()
	if old != "" {
		os.Remove(filepath.Join(dir, old))
	}
	jsonOut(w, 200, map[string]any{"ok": true, "avatar": fname})
}

func safeFileName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	b := make([]rune, 0, len(s))
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.' {
			b = append(b, r)
		}
	}
	if len(b) == 0 {
		return "user"
	}
	return string(b)
}

// avatarServe: giriş yapmış herhangi bir kullanıcı, başka bir kullanıcının profil resmini
// görebilir (ör. Kullanıcılar listesinde); dosya adı yalnızca kayıtlı bir User.Avatar
// değerinden türetildiği için rastgele yol gezintisine kapalıdır.
func (s *Server) avatarServe(w http.ResponseWriter, r *http.Request, _ *User) {
	name := filepath.Base(r.PathValue("file"))
	if name == "." || name == "/" || strings.Contains(r.PathValue("file"), "..") {
		errOut(w, 400, "geçersiz dosya adı")
		return
	}
	st := s.app.st
	st.mu.RLock()
	known := false
	for _, u := range st.D.Users {
		if u.Avatar == name {
			known = true
			break
		}
	}
	st.mu.RUnlock()
	if !known {
		errOut(w, 404, "bulunamadı")
		return
	}
	w.Header().Set("Cache-Control", "private, max-age=3600")
	http.ServeFile(w, r, filepath.Join(st.dir, "avatars", name))
}
