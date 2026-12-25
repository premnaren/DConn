//
// DConnRootView.swift
// DConnUI
//
// Phase 0 foundation view confirming DConn branding and layered separation.
// Full onboarding, nearby peers, public mesh, and private chat screens land in Phase 7.
//

import DConnIdentity
import DConnMessaging
import DConnPrivacy

#if canImport(SwiftUI)
import SwiftUI

public struct DConnRootView: View {
    public init() {}

    public var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                Image(systemName: "dot.radiowaves.left.and.right")
                    .font(.system(size: 44))
                    .foregroundStyle(.tint)

                Text("DConn")
                    .font(.largeTitle.bold())

                Text("Offline-First Privacy-Preserving BLE Mesh")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                Divider()

                VStack(alignment: .leading, spacing: 8) {
                    Label("Dynamic Application Identity Ready", systemImage: "person.badge.key.fill")
                    Label("Restricted Announcements Policy Configured", systemImage: "eye.slash.fill")
                    Label("BLE Mesh Transport: Scheduled (Phase 1)", systemImage: "antenna.radiowaves.left.and.right")
                }
                .font(.footnote)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
                .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 12))
            }
            .padding()
            .navigationTitle("DConn Foundation")
        }
    }
}

#Preview {
    DConnRootView()
}
#endif
