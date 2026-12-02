import SwiftUI

struct BypassDomainsView: View {
    @Binding var domains: [String]
    @State private var newDomain: String = ""

    var body: some View {
        Form {
            Section("Direct Domains") {
                ForEach(domains, id: \.self) { domain in
                    Text(domain)
                }
                .onDelete { offsets in
                    domains.remove(atOffsets: offsets)
                }

                HStack {
                    TextField("home.arpa", text: $newDomain)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button("Add") {
                        let cleaned = newDomain.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !cleaned.isEmpty && !domains.contains(cleaned) {
                            domains.append(cleaned)
                            newDomain = ""
                        }
                    }
                    .disabled(newDomain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        .navigationTitle("Bypass Domains")
        .navigationBarTitleDisplayMode(.inline)
    }
}
