#!/usr/bin/env ruby
# sbx_sync.rb — sync browser-sandbox Clash users/groups (managed by sbxctl on the control host).
#
#   sbx_sync.rb nodes                 -> JSON: every real proxy node, last delay, groups currently routed to it
#   sbx_sync.rb sync [--apply] < JSON -> JSON in: [{"name":"gsbx1","node":"🇺🇸 美国|04|达拉斯"}, ...]
#                                         the FULL desired set; anything else named 沙盒-* is removed.
#
# Per sandbox N: custom_group "沙盒-N" (select, exactly one node, REJECT if node disappears)
#                region_gateway.extra_users  N: 沙盒-N
# Text edits keep every comment in policy.yaml. Without --apply only a validated candidate is built.
require "yaml"

def jstr(s) = '"' + s.to_s.gsub(/[\\"\u0000-\u001f]/) { |c| c == "\\" ? "\\\\" : c == '"' ? '\\"' : format("\\u%04x", c.ord) } + '"'
def jdump(o)
  case o
  when Hash then "{" + o.map { |k, v| "#{jstr(k)}:#{jdump(v)}" }.join(",") + "}"
  when Array then "[" + o.map { |v| jdump(v) }.join(",") + "]"
  when String, Symbol then jstr(o)
  when nil then "null"
  else o.to_s
  end
end
def jparse(s) = YAML.safe_load(s)
def cp(src, dst) = (File.binwrite(dst, File.binread(src)); File.chmod(File.stat(src).mode & 0o777, dst))

DIR      = "/etc/openclash/custom"
POLICY   = "#{DIR}/policy.yaml"
ENGINE   = "#{DIR}/policy_engine.rb"
RUNNING  = "/etc/openclash/" + File.basename(`uci -q get openclash.config.config_path`.strip)  # generated config clash runs
WORK     = "/tmp/sbx_sync"
B_START  = "  # >>> sbx-groups (managed by sbxctl, do not edit by hand)"
B_END    = "  # <<< sbx-groups"
NAME_RE  = /\A[a-z][a-z0-9]{1,15}\z/

def die(msg) = (STDOUT.puts(jdump({ ok: false, error: msg })); exit 1)

def api(method, path, body = nil)
  secret = YAML.load_file(RUNNING)["secret"].to_s
  cmd = ["curl", "-s", "-m", "15", "-X", method, "-H", "Authorization: Bearer #{secret}",
         "-H", "Content-Type: application/json"]
  cmd += ["-d", body] if body
  cmd << "http://127.0.0.1:9090#{path}"
  out = IO.popen(cmd, &:read)
  out.empty? ? {} : jparse(out)
end

def proxies = api("GET", "/proxies")["proxies"] || {}
GROUP_TYPES = %w[Selector Fallback URLTest LoadBalance Relay].freeze

def resolve(px, name, depth = 0)
  p = px[name]
  return name if p.nil? || !GROUP_TYPES.include?(p["type"]) || depth > 8
  p["now"] ? resolve(px, p["now"], depth + 1) : nil
end

if ARGV[0] == "nodes"
  px = proxies
  used = Hash.new { |h, k| h[k] = [] }
  px.each { |n, p| next unless %w[Selector Fallback URLTest].include?(p["type"]); r = resolve(px, n); used[r] << n if r }
  nodes = px.reject { |n, p| GROUP_TYPES.include?(p["type"]) || %w[Direct Reject RejectDrop Compatible Pass Dns].include?(p["type"]) }
            .map { |n, p| { name: n, type: p["type"], delay: (p["history"] || []).last&.dig("delay"), used_by: used[n] } }
  puts(jdump({ ok: true, nodes: nodes }))
  exit 0
end

die "usage: sbx_sync.rb nodes | sync [--apply] < desired.json" unless ARGV[0] == "sync"
apply = ARGV.include?("--apply")
desired = jparse(STDIN.read)
die "desired set must be a list" unless desired.is_a?(Array)

text = File.read(POLICY)
cur = YAML.safe_load(text, aliases: true)
reserved = (cur.dig("regions") || {}).keys.map(&:to_s) +
           (cur.dig("region_gateway", "extra_users") || {}).reject { |u, g| g.to_s == "沙盒-#{u}" }.keys.map(&:to_s)
running_proxies = YAML.load_file(RUNNING)["proxies"].map { |p| p["name"] }
seen_nodes = {}
desired.each do |s|
  die "bad name #{s['name'].inspect}" unless s["name"].to_s =~ NAME_RE
  die "name #{s['name']} collides with an existing Clash user" if reserved.include?(s["name"])
  die "node #{s['node'].inspect} not in current subscription" unless running_proxies.include?(s["node"])
  die "node #{s['node']} used by both #{seen_nodes[s['node']]} and #{s['name']}" if seen_nodes[s["node"]]
  seen_nodes[s["node"]] = s["name"]
end

# --- 1. groups block (migrate the hand-written gsbx1 block on first run) ---
lines = text.lines
if (a = lines.index { |l| l.rstrip == B_START })
  b = lines.index { |l| l.rstrip == B_END } or die "end marker missing"
else
  a = lines.index { |l| l =~ /^  # --- Browser sandbox gsbx1/ } or die "cannot find sandbox groups anchor"
  b = (a + 1...lines.size).find { |i| lines[i] =~ /^  # --- / } or die "cannot find end of gsbx1 block"
  b -= 1
end
block = [B_START + "\n"]
desired.each do |s|
  block << "  - name: #{jstr("沙盒-" + s['name'])}\n"
  block << "    type: select\n"
  block << "    selector:\n"
  block << "      parts:\n"
  block << "        - include: [#{jstr(s['node'])}]\n"
  block << "      empty_fallback_list: [\"REJECT\"]\n"
end
block << B_END + "\n" << "\n"
block.pop # trailing blank is normalised below
lines[a..b] = block
e = a + block.size
lines.delete_at(e) while e < lines.size && lines[e].strip.empty?
lines.insert(e, "\n")

# --- 2. extra_users ---
ui = lines.index { |l| l.rstrip == "  extra_users:" } or die "extra_users not found"
lines.reject!.with_index { |l, i| i > ui && l =~ /^    ([a-z][a-z0-9]*): "?沙盒-\1"?\s*$/ }
ue = ui + 1
ue += 1 while ue < lines.size && lines[ue] =~ /^    \S/
lines.insert(ue, *desired.map { |s| "    #{s['name']}: #{jstr('沙盒-' + s['name'])}\n" })
new_text = lines.join

# --- 3. validate policy ---
np = YAML.safe_load(new_text, aliases: true)
groups = np["custom_groups"].select { |g| g["name"].to_s.start_with?("沙盒-") }
die "policy group mismatch" unless groups.map { |g| g["name"] }.sort == desired.map { |s| "沙盒-#{s['name']}" }.sort
users = np["region_gateway"]["extra_users"]
die "policy user mismatch" unless desired.all? { |s| users[s["name"]] == "沙盒-#{s['name']}" } &&
                                  users.count { |u, g| g.to_s.start_with?("沙盒-") } == desired.size
die "non-sandbox policy changed" unless cur.merge("custom_groups" => nil, "region_gateway" => nil) ==
                                        np.merge("custom_groups" => nil, "region_gateway" => nil)

# --- 4. candidate running config ---
Dir.mkdir(WORK, 0o700) unless Dir.exist?(WORK)
File.write("#{WORK}/policy.yaml", new_text)
cfg = YAML.load_file(RUNNING)
cfg["proxy-groups"].reject! { |g| g["name"].to_s.start_with?("沙盒-") }
File.open("#{WORK}/cand.yaml", "w") { |f| YAML.dump(cfg, f) }
system("ruby", ENGINE, "#{WORK}/cand.yaml", "#{WORK}/policy.yaml", out: :err) or die "policy_engine failed"
cand = YAML.load_file("#{WORK}/cand.yaml")
desired.each do |s|
  g = cand["proxy-groups"].find { |x| x["name"] == "沙盒-#{s['name']}" } or die "candidate lacks group for #{s['name']}"
  die "group #{g['name']} resolved to #{g['proxies'].inspect}, want only #{s['node']}" unless g["proxies"] == [s["node"]]
end
extra = cand["proxy-groups"].map { |g| g["name"] }.select { |n| n.start_with?("沙盒-") } - desired.map { |s| "沙盒-#{s['name']}" }
die "candidate still has stale groups #{extra}" unless extra.empty?
check = IO.popen({ "SAFE_PATHS" => "/usr/share/openclash:#{WORK}" },
                 ["/etc/openclash/clash", "-t", "-d", "/etc/openclash", "-f", "#{WORK}/cand.yaml"], err: [:child, :out], &:read)
die "clash -t failed: #{check.lines.last(2).join}" unless $?.success?
changed = new_text != text

unless apply
  puts(jdump({ ok: true, applied: false, policy_changed: changed, groups: groups.map { |g| g["name"] } }))
  exit 0
end

# --- 5. install + hot reload ---
sel = ->(px) { px.select { |n, p| p["type"] == "Selector" && !n.start_with?("沙盒-") }.transform_values { |p| p["now"] } }
before = sel.(proxies)
ts = Time.now.strftime("%Y%m%d-%H%M%S")
cp(POLICY, "#{POLICY}.bak-sbxctl-#{ts}")
cp(RUNNING, "#{RUNNING}.bak-sbxctl-#{ts}")
File.write(POLICY, new_text)
cp("#{WORK}/cand.yaml", RUNNING)
r = api("PUT", "/configs?force=true", jdump({ path: RUNNING }))
die "reload failed: #{r}" unless r.empty?
sleep 3
px = proxies
after = sel.(px)
state = desired.map { |s| { name: s["name"], now: px.dig("沙盒-#{s['name']}", "now") } }
bad = state.reject { |x| x[:now] == desired.find { |s| s["name"] == x[:name] }["node"] }
drift = before.select { |k, v| after[k] && after[k] != v }.map { |k, v| { group: k, before: v, after: after[k] } }
# keep the last 5 backups of each kind
%W[#{POLICY} #{RUNNING}].each { |f| Dir["#{f}.bak-sbxctl-*"].sort[0...-5].each { |o| File.delete(o) } }
puts(jdump({ ok: bad.empty?, applied: true, backup: ts, sandboxes: state, selector_drift: drift }))
exit(bad.empty? ? 0 : 1)
