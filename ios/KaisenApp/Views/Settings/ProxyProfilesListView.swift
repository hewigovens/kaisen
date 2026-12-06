import SwiftUI

struct ProxyProfilesListView: View {
    @Binding var profiles: [StoredProxyProfile]
    @Binding var selectedProfileID: UUID?
    @State private var addingProfile: StoredProxyProfile?
    @State private var probing = false
    @State private var probeResults: [UUID: ProxyValidationResult] = [:]

    var body: some View {
        Form {
            Section {
                Button {
                    selectedProfileID = nil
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
                ForEach($profiles) { $profile in
                    HStack(spacing: 12) {
                        Button {
                            selectedProfileID = profile.id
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
                            selectedProfileID = profile.id
                        }
                        Button("Delete", role: .destructive) {
                            deleteProfile(id: profile.id)
                        }
                    }
                }
                .onDelete { offsets in
                    let deletedIDs = Set(offsets.map { profiles[$0].id })
                    profiles.remove(atOffsets: offsets)
                    for idx in profiles.indices {
                        if let dialer = profiles[idx].dialerProxyID, deletedIDs.contains(dialer) {
                            profiles[idx].dialerProxyID = nil
                        }
                    }
                    if let sel = selectedProfileID, deletedIDs.contains(sel) {
                        selectedProfileID = profiles.first?.id
                    }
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
                profiles.append(created)
                if selectedProfileID == nil {
                    selectedProfileID = created.id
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
            let nameByID = Dictionary(uniqueKeysWithValues: snapshot.map { ($0.id, $0.displayName) })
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
                        if res.ok, let idx = profiles.firstIndex(where: { $0.id == id }),
                           profiles[idx].protocolKind != res.resolvedProtocol
                        {
                            profiles[idx].protocolKind = res.resolvedProtocol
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

    private func deleteProfile(id: UUID) {
        profiles.removeAll { $0.id == id }
        for idx in profiles.indices where profiles[idx].dialerProxyID == id {
            profiles[idx].dialerProxyID = nil
        }
        if selectedProfileID == id {
            selectedProfileID = profiles.first?.id
        }
    }
}
