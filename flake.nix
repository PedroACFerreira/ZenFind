{
  description = "ZenFind (zf / zfd / zf-shim / zenfindd / zenfind-ui) — Instant whole-disk Linux file finder";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in {
          # Headless CLI, shim, + daemon package (zero GUI/X11/Wayland dependencies).
          default = pkgs.rustPlatform.buildRustPackage {
            pname = "zenfind";
            version = "0.7.0";
            src = pkgs.lib.cleanSource ./.;
            cargoLock.lockFile = ./Cargo.lock;
            cargoBuildFlags = [ "-p" "zenfind-cli" "-p" "zenfind-daemon" ];
            nativeBuildInputs = [ pkgs.installShellFiles ];
            doCheck = false;
            postInstall = ''
              installShellCompletion --cmd zf \
                --bash <($out/bin/zf --completions bash) \
                --fish <($out/bin/zf --completions fish) \
                --zsh <($out/bin/zf --completions zsh)
            '';
            meta = with pkgs.lib; {
              description = "Instant whole-disk Linux file finder with Everything syntax, fd/find/plocate shims, and live watching";
              homepage = "https://github.com/PedroACFerreira/ZenFind";
              license = with licenses; [ mit asl20 ];
              platforms = platforms.linux;
              mainProgram = "zf";
            };
          };

          # Full suite including the native `zenfind-ui` desktop app.
          gui = let
            guiLibs = with pkgs; [
              libxkbcommon
              wayland
              xorg.libX11
              xorg.libXcursor
              xorg.libXi
              xorg.libXrandr
              libGL
            ];
          in pkgs.rustPlatform.buildRustPackage {
            pname = "zenfind-full";
            version = "0.7.0";
            src = pkgs.lib.cleanSource ./.;
            cargoLock.lockFile = ./Cargo.lock;
            nativeBuildInputs = [ pkgs.pkg-config pkgs.installShellFiles pkgs.makeWrapper ];
            buildInputs = guiLibs;
            doCheck = false;
            postInstall = ''
              wrapProgram $out/bin/zenfind-ui \
                --prefix LD_LIBRARY_PATH : ${pkgs.lib.makeLibraryPath guiLibs}
              installShellCompletion --cmd zf \
                --bash <($out/bin/zf --completions bash) \
                --fish <($out/bin/zf --completions fish) \
                --zsh <($out/bin/zf --completions zsh)
              install -Dm644 scripts/zenfind.svg $out/share/icons/hicolor/scalable/apps/zenfind.svg
              mkdir -p $out/share/applications
              sed "s|%h/.local/bin|$out/bin|g" scripts/zenfind.desktop > $out/share/applications/zenfind.desktop
            '';
            meta = with pkgs.lib; {
              description = "ZenFind full suite (zf, zfd, zf-shim, zenfindd, and zenfind-ui desktop app)";
              homepage = "https://github.com/PedroACFerreira/ZenFind";
              license = with licenses; [ mit asl20 ];
              platforms = platforms.linux;
              mainProgram = "zf";
            };
          };
        });
    };
}
