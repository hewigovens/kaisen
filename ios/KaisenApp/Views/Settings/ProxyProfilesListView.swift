import SwiftUI

struct ProxyProfilesListView: View {
    @Bindable var manager: TunnelManager
    @State private var addingProfile: StoredProxyProfile?
    @State private var probing = false
    @State private var probeResults: [UUID: ProxyValidationResult] = [:]

    private var profiles: [StoredProxyProfile] {
        manager.settings.proxyProfiles
    }

    private var selectedProfileID: UUID? {
        manager.settings.selectedProxyProfileID
    }

    var body: some View {
        Form {
            Section {
                Button {
                    manager.selectProxyProfile(nil)
                } label: {
                    HStack {
                        Text("Off (Direct)")
                            .foregroundStyle(.primary)
                        Spacer()
                        if selectedProfileID == nil {
                            Image(systemName: "checkmark")
                                .foregroundStyle(.tint)
                                .fontWeight(.semibold)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }

            Section("Profiles") {
                ForEach($manager.settings.proxyProfiles) { $profile in
                    HStack(spacing: 12) {
                        Button {
                            manager.selectProxyProfile(profile.id)
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(profile.displayName)
                                        .foregroundStyle(.primary)
                                    Text(subtitle(for: profile))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                if let res = probeResults[profile.id] {
                                    latencyBadge(res)
                                }
                                if selectedProfileID == profile.id {
                                    Image(systemName: "checkmark")
                                        .foregroundStyle(.tint)
                                        .fontWeight(.semibold)
                                }
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        NavigationLink {
                            ProxyProfileEditorView(profile: $profile, allProfiles: profiles)
                        } label: {
                            EmptyView()
                        }
                        .frame(width: 20)
                    }
                    .contextMenu {
                        Button("Select") {
                            manager.selectProxyProfile(profile.id)
                        }
                        Button("Delete", role: .destructive) {
                            manager.deleteProxyProfiles(ids: [profile.id])
                        }
                    }
                }
                .onDelete { offsets in
                    let deletedIDs = Set(offsets.map { profiles[$0].id })
                    manager.deleteProxyProfiles(ids: deletedIDs)
                }

                Button {
                    addingProfile = .empty()
                } label: {
                    Label("Add Proxy Profile", systemImage: "plus")
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("HTTP Proxy")
        .kaisenInlineTitle()
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    testAllProfiles()
                } label: {
                    if probing {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Label("Test All", systemImage: "bolt.horizontal")
                    }
                }
                .disabled(probing || profiles.isEmpty)
                .help("Test latency for all proxy profiles")
            }
        }
        .sheet(item: $addingProfile) { draft in
            NewProxyProfileSheet(draft: draft, allProfiles: profiles) { created in
                manager.settings.proxyProfiles.append(created)
                if selectedProfileID == nil {
                    manager.selectProxyProfile(created.id)
                }
            }
        }
    }

    @ViewBuilder
    private func latencyBadge(_ res: ProxyValidationResult) -> some View {
        let color: Color = if !res.ok {
            .red
        } else if res.latencyMs < 200 {
            .green
        } else {
            .orange
        }
        Text(res.ok ? "\(res.latencyMs) ms" : "Failed")
            .font(.caption.monospacedDigit().weight(.medium))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.12), in: Capsule())
    }

    private func testAllProfiles() {
        let snapshot = profiles.filter { !$0.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        guard !snapshot.isEmpty else { return }
        probing = true
        probeResults = [:]

        Task {
            let nameByID = snapshot.uniqueFfiNames()
            let ffiAll = snapshot.map { $0.toFfiProfile(nameByID: nameByID) }
            await withTaskGroup(of: (UUID, ProxyValidationResult).self) { group in
                for item in snapshot {
                    let target = item.toFfiProfile(nameByID: nameByID)
                    group.addTask {
                        // Run blocking FFI validation on GCD so Swift's cooperative pool stays responsive.
                        let res = await withCheckedContinuation { continuation in
                            DispatchQueue.global(qos: .userInitiated).async {
                                continuation.resume(returning: validateProxy(profile: target, allProfiles: ffiAll))
                            }
                        }
                        return (item.id, res)
                    }
                }
                for await (id, res) in group {
                    await MainActor.run {
                        probeResults[id] = res
                        if res.ok, let idx = manager.settings.proxyProfiles.firstIndex(where: { $0.id == id }),
                           manager.settings.proxyProfiles[idx].protocolKind != res.resolvedProtocol
                        {
                            manager.settings.proxyProfiles[idx].protocolKind = res.resolvedProtocol
                        }
                    }
                }
            }
            await MainActor.run {
                probing = false
            }
        }
    }

    private func subtitle(for profile: StoredProxyProfile) -> String {
        let base = "\(profile.protocolKind.shortLabel) · \(profile.addressText)"
        if profile.protocolKind == .http2,
           let dialerID = profile.dialerProxyID,
           let dialer = profiles.first(where: { $0.id == dialerID })
        {
            return "\(base) · via \(dialer.displayName)"
        }
        return base
    }
}
