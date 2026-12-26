class Agentmesh < Formula
  desc "Zero-trust local LLM gateway and P2P mesh for AI agents"
  homepage "https://google.github.io/agentmesh/"
  url "https://github.com/google/agentmesh/archive/refs/tags/v0.3.0.tar.gz"
  sha256 "3bcd2902106ba77a4d5baa1c6d9d8325d267e71ab291f5c662778a335e2373f0"
  license "Apache-2.0"
  head "https://github.com/google/agentmesh.git", branch: "main"

  depends_on "go" => :build

  def install
    ver = build.head? ? "devel" : "v#{version}"
    ldflags = %W[
      -s -w
      -X github.com/google/agentmesh/internal/version.Version=#{ver}
    ]

    %w[
      agentmesh-node
      agentmesh-one
    ].each do |cmd|
      next unless File.directory?("cmd/#{cmd}")

      ENV["CGO_ENABLED"] = "0"
      system "go", "build", *std_go_args(output: bin/cmd, ldflags:), "./cmd/#{cmd}"
    end

    if File.directory?("cmd/agentmesh-tray")
      # macOS AppKit status bar requires CGO; Linux D-Bus StatusNotifierItem is pure Go.
      ENV["CGO_ENABLED"] = OS.mac? ? "1" : "0"
      system "go", "build", *std_go_args(output: bin/"agentmesh-tray", ldflags:), "./cmd/agentmesh-tray"
    end

    if File.exist?("agents/plugin.json")
      (pkgshare/"plugin").install "agents/plugin.json", "agents/mcp.json",
                                 "agents/mcp_config.json", "agents/gemini-extension.json",
                                 "agents/.mcp.json"
      (pkgshare/"plugin/.claude-plugin").install "agents/.claude-plugin/plugin.json"
      (pkgshare/"plugin/skills/agentmesh").install "agents/skills/agentmesh/SKILL.md"
    end
  end

  service do
    run [opt_bin/"agentmesh-node", "run", "--bind-addr", "127.0.0.1:8080"]
    keep_alive true
    log_path var/"log/agentmesh-node.log"
    error_log_path var/"log/agentmesh-node.log"
  end

  def caveats
    <<~EOS
      To keep the Agent Mesh node running at login:
        brew services start agentmesh
      You can also install the user service directly with:
        agentmesh-node init --service

      Launch the desktop menu bar / system tray switcher:
        agentmesh-tray

      Portable Agent Plugins v1.0.0 package:
        #{opt_pkgshare}/plugin
    EOS
  end

  test do
    assert_match "v#{version}", shell_output("#{bin}/agentmesh-node --version") unless build.head?

    port = free_port
    pid = spawn bin/"agentmesh-one",
                "--bind-address", "127.0.0.1",
                "--port", port.to_s,
                "--data-dir", testpath/"data",
                "--no-join-token",
                "--enroll-qr=false"
    output = shell_output("curl -fsS --retry 15 --retry-delay 1 --retry-connrefused http://127.0.0.1:#{port}/healthz")
    assert_match '"status":"ok"', output
  ensure
    if pid
      begin
        Process.kill("TERM", pid)
        Process.wait(pid)
      rescue Errno::ESRCH, Errno::ECHILD
        # Process already exited or was already reaped.
      end
    end
  end
end
