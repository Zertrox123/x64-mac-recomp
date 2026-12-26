class X64MacRecomp < Formula
  desc "Static x86/x86-64 to Apple Silicon ARM64 recompiler for Windows & Linux binaries"
  homepage "https://github.com/Zertrox123/x64-mac-recomp"
  url "https://github.com/Zertrox123/x64-mac-recomp/archive/refs/tags/v1.0.2.tar.gz"
  sha256 "fd3a8fff5252945bb34b013e2ebb02e82d782bfc2e2171e8acd3787f36d5cc54"
  license "MIT"
  head "https://github.com/Zertrox123/x64-mac-recomp.git", branch: "main"

  depends_on arch: :arm64
  depends_on :macos
  depends_on "cairo"
  depends_on "capstone"
  depends_on "innoextract"
  depends_on "lld"
  depends_on "molten-vk"
  depends_on "mono"
  depends_on "p7zip"
  depends_on "pango"
  depends_on "sdl2"
  depends_on "vulkan-headers"

  def install
    libexec.install "tools", "runtime", "bin", "Makefile"
    system "python3", libexec/"tools/gen_vulkan64.py",
           "--xml", Formula["vulkan-headers"].opt_share/"vulkan/registry/vk.xml",
           "-o", libexec/"runtime/vulkan64_gen.inc"
    system "python3", libexec/"tools/gen_opengl64.py", "-o", libexec/"runtime/opengl64_gen.inc"
    (libexec/"build").mkpath
    capstone = Formula["capstone"]
    system ENV.cc, "-O2", "-shared", "-fPIC",
           "-I#{capstone.opt_include}",
           libexec/"tools/x86dec.c",
           "-L#{capstone.opt_lib}", "-lcapstone",
           "-Wl,-rpath,#{capstone.opt_lib}",
           "-o", libexec/"build/libx86dec.dylib"
    chmod 0755, libexec/"bin/x64-mac-recomp"
    bin.install_symlink libexec/"bin/x64-mac-recomp"
  end

  def caveats
    <<~EOS
      Run the interactive launcher:
        x64-mac-recomp

      Or recompile a Windows executable directly into a macOS .dmg:
        x64-mac-recomp /path/to/Game.exe

      Optional: install .NET 9 ARM64 for Godot C# games:
        brew install dotnet@9
    EOS
  end

  test do
    assert_match "x64-mac-recomp", shell_output("#{bin}/x64-mac-recomp --help")
  end
end
