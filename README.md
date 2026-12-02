# FTP Sürücü

[**macOS için indir (Apple Silicon ve Intel)**](https://github.com/ridvanozkan70/FTPSurucu/releases/download/v1.1.0-preview.1/FTPSurucu-1.1.0-preview.1-macOS-universal.zip) · [Sürüm notları](https://github.com/ridvanozkan70/FTPSurucu/releases/tag/v1.1.0-preview.1)

Bu ön sürüm Apple noter onayı bekliyor.

FTP ve FTPS sunucularını macOS Finder’da disk olarak bağlayan ücretsiz ve açık kaynaklı bir uygulama. Açık ve kapalı FTPS (explicit ve implicit) desteklenir.

## Kurulum ve kullanım

- macOS 14 veya üzeri, Apple Silicon ya da Intel.
- Derleme için Xcode veya Xcode Command Line Tools gerekir. Hazır paket de Xcode Command Line Tools ile sağlanan `/usr/bin/python3` (3.9 veya üzeri) kullanır.
- Kaynaktan derlemek için proje dizininde `./mac/build.sh` çalıştır. Çıktı `dist/FTP Sürücü.app` olur.
- Uygulamada **Yeni Bağlantı** ile sunucu ayarlarını gir, **Dene** ile kontrol et ve **Kaydet ve Bağla** ile Finder’da aç.

## Parolalar ve bağlantılar

Parolalar macOS Anahtar Zinciri’nde saklanır. Önceki sürümün kayıtları uygulama açıldığında taşınır. macOS parola erişimi sorarsa tek seferlik izin için **İzin Ver** seçeneğini kullan. Toplu dışa aktarım şifreleri varsayılan olarak dışarıda bırakır. **Göster** etkinse metin ve kaydedilen dosyalar şifreleri açık biçimde içerebilir.

Finder köprüsü yalnızca `127.0.0.1` üzerinde çalışır ve her bağlama için ayrı bir kimlik bilgisi kullanır. Uzak sunucuya şifreli bağlantı için FTPS ve sertifika doğrulaması kullan. Düz FTP, ağ üzerinden parolayı ve dosyaları şifresiz aktarır.

İsteğe bağlı terminal paneli (`./ftp-surucu panel`) yalnızca yerel bağlantı kabul eder ve her çalıştırmada yeni bir oturum anahtarı kullanır.

## Geliştirme ve yayın

```sh
./ftp-surucu selftest
./ftp-surucu selftest --mount
```

İkinci komut yerel test sunucusunu macOS’a bağlar ve dosya okuma ile yazmayı doğrular. Derleme betiği iki mimariyi tek uygulamada paketler ve yerel deneme için ad hoc imza kullanır. Genel dağıtımda `FTPSURUCU_SIGN_IDENTITY` ile Developer ID Application kimliğini belirt. Paketi [Apple’ın noter onayı](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) sonrasında ZIP olarak GitHub Releases’a ekle.

Kaynak depoya kullanıcı bağlantı kayıtları, loglar, şifreli dışa aktarım dosyaları veya derlenmiş paket eklenmez. İndirilebilir paketi yayınlamadan önce temiz bir Intel Mac ve Apple Silicon Mac üzerinde kurulum ile Finder bağlantısını dene.

## English

FTP Sürücü is a free, open-source macOS application for mounting FTP and FTPS servers in Finder. It supports macOS 14 and later. Build from source with `./mac/build.sh`, then open `dist/FTP Sürücü.app`. The build uses Xcode tools and the app uses `/usr/bin/python3` (Python 3.9 or later), supplied by Xcode Command Line Tools. Run `./ftp-surucu selftest --mount` to verify the local FTP-to-Finder workflow. Passwords are stored in Keychain and are omitted from bulk exports by default.

[MIT License](LICENSE)
