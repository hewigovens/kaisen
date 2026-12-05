import SwiftUI

struct ProxyProfilesListView: View {
    @Binding var profiles: [StoredProxyProfile]
    @Binding var selectedProfileID: UUID?
    @State private var addingProfile: StoredProxyProfile?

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
        .sheet(item: $addingProfile) { draft in
            NewProxyProfileSheet(draft: draft, allProfiles: profiles) { created in
                profiles.append(created)
                if selectedProfileID == nil {
                    selectedProfileID = created.id
                }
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
