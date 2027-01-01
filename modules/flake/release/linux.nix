{
  pkgs,
  archive,
}:
let
  inherit (archive) target version;
  x86 = pkgs.stdenv.hostPlatform.isx86_64;
  arch = if x86 then "amd64" else "arm64";
  rpmArch = if x86 then "x86_64" else "aarch64";
  files = {
    safix = "bin/safix";
    "completions/safix.bash" = "share/bash-completion/completions/safix";
    "completions/_safix" = "share/zsh/site-functions/_safix";
    "completions/safix.fish" = "share/fish/vendor_completions.d/safix.fish";
    "completions/safix.nu" = "share/nushell/vendor/autoload/safix.nu";
    LICENSE-MIT = "share/doc/safix/LICENSE-MIT";
    LICENSE-APACHE = "share/doc/safix/LICENSE-APACHE";
    "safix.1.gz" = "share/man/man1/safix.1.gz";
  };
  package =
    v: tarball:
    let
      config = pkgs.writeText "nfpm.yaml" (
        builtins.toJSON {
          name = "safix";
          inherit arch;
          platform = "linux";
          version = v;
          release = "1";
          maintainer = "safix maintainers <noreply@github.com>";
          homepage = "https://github.com/sernl/safix";
          description = "Manage secrets in Git with SOPS and age";
          license = "MIT OR Apache-2.0";
          mtime = "2000-01-01T00:00:00Z";
          overrides.deb.depends = [
            "age"
            "git"
            "bubblewrap"
            "openssh-client"
          ];
          overrides.rpm.depends = [
            "age"
            "git-core"
            "bubblewrap"
            "openssh-clients"
          ];
          contents = pkgs.lib.mapAttrsToList (src: path: {
            inherit src;
            dst = "/usr/${path}";
            file_info = {
              owner = "root";
              group = "root";
              mode = if src == "safix" then 493 else 420;
            };
          }) files;
        }
      );
    in
    pkgs.runCommand "safix-linux-packages-${v}"
      {
        nativeBuildInputs = [
          pkgs.nfpm
          pkgs.help2man
        ];
        allowedReferences = [ ];
      }
      ''
        export SOURCE_DATE_EPOCH=946684800
        tar -xzf ${tarball} --strip-components=1
        help2man --no-info --no-discard-stderr --name='Manage secrets in Git with SOPS and age' ./safix > safix.1
        gzip -n -9 safix.1
        touch -d "@$SOURCE_DATE_EPOCH" safix.1.gz
        mkdir "$out"
        nfpm package -f ${config} -p deb -t "$out/safix_${v}-1_${arch}.deb"
        nfpm package -f ${config} -p rpm -t "$out/safix-${v}-1.${rpmArch}.rpm"
      '';
  packages = package version "${archive}/${archive.stem}.tar.gz";
in
{
  inherit packages;
  # The first packages postdate 0.9.0. Exercise a real binary replacement using
  # its attested archive, not a relabelled copy of the new build.
  previous = package "0.9.0" (
    pkgs.fetchurl {
      url = "https://github.com/sernl/safix/releases/download/v0.9.0/safix-0.9.0-${target}.tar.gz";
      sha256 =
        if x86 then
          "72d6e475b8d69551569f4fdeb7c01d4f656893303a9edeaecfc347dd42856aa5"
        else
          "95c1a15d5cf09aac1541ef4239b9346da72cbcfcae5f8d808a1f353327c3a389";
    }
  );
  check =
    pkgs.runCommand "safix-release-packages"
      {
        nativeBuildInputs = [
          pkgs.dpkg
          pkgs.rpm
          pkgs.libarchive
        ];
      }
      ''
        tar -xzf ${archive}/${archive.stem}.tar.gz --strip-components=1
        mkdir rpm deb
        dpkg-deb --extract ${packages}/*.deb deb
        dpkg-deb --control ${packages}/*.deb control
        test -z "$(find control -type f -perm /111)"
        test "$(dpkg-deb -f ${packages}/*.deb Architecture)" = ${arch}
        bsdtar -xf ${packages}/*.rpm -C rpm
        rpm --dbpath "$PWD/rpmdb" -qp --scripts ${packages}/*.rpm > scripts
        test ! -s scripts
        test "$(rpm --dbpath "$PWD/rpmdb" -qp --qf '%{ARCH}' ${packages}/*.rpm)" = ${rpmArch}
        diff -r deb/usr rpm/usr
        test -x deb/usr/bin/safix
        gzip -dc deb/usr/share/man/man1/safix.1.gz > manual
        for command in init rotate deploy host; do
          grep -Eq "safix.* $command( |$)" manual
        done
        ${pkgs.lib.concatStrings (
          pkgs.lib.mapAttrsToList (
            src: path:
            pkgs.lib.optionalString (src != "safix.1.gz") ''
              cmp ${src} deb/usr/${path}
            ''
          ) files
        )}
        touch "$out"
      '';
}
