import SwiftUI
import SafariServices

@main
struct LeadDesk: App {
    var body: some Scene {
        WindowGroup {
            TeamHome()
        }
    }
}

private struct TeamHome: View {
    private let workspace = URL(string: Bundle.main.object(forInfoDictionaryKey: "WorkspaceURL") as? String ?? "https://example.org")!
    private let team = Bundle.main.object(forInfoDictionaryKey: "TeamName") as? String ?? "My team"
    private let regions = Bundle.main.object(forInfoDictionaryKey: "Regions") as? [String] ?? ["North", "South"]
    @State private var showingWorkspace = false
    @Environment(\.openURL) private var openURL
    private let mint = Color(red: 0.40, green: 0.92, blue: 0.78)

    var body: some View {
        ZStack {
            LinearGradient(colors: [Color(red: 0.04, green: 0.12, blue: 0.19),
                                    Color(red: 0.05, green: 0.24, blue: 0.26)],
                           startPoint: .topLeading, endPoint: .bottomTrailing)
                .ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    Label(team, systemImage: "shield.lefthalf.filled")
                        .font(.title2.bold()).foregroundStyle(mint)
                    VStack(alignment: .leading, spacing: 12) {
                        Text("Team leads").font(.largeTitle.bold())
                        Text("Sign in with your team account to see the latest leads and follow-ups for both regions.")
                            .foregroundStyle(.white.opacity(0.85))
                    }.padding(.top, 52)
                    VStack(alignment: .leading, spacing: 16) {
                        Label(regions.first ?? "North", systemImage: "mappin.and.ellipse")
                        Divider().overlay(.white.opacity(0.3))
                        Label(regions.last ?? "South", systemImage: "mappin.and.ellipse")
                    }
                    .padding(20)
                    .background(.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 20))
                    Button {
                        showingWorkspace = true
                    } label: {
                        HStack {
                            Text("Open live leads")
                            Spacer()
                            Image(systemName: "arrow.right")
                        }
                        .font(.headline)
                        .foregroundStyle(Color.black)
                        .padding(18)
                        .background(mint, in: RoundedRectangle(cornerRadius: 16))
                    }
                    Button {
                        openURL(workspace)
                    } label: {
                        Label("Open in browser", systemImage: "safari")
                            .frame(maxWidth: .infinity, minHeight: 44)
                    }.tint(mint)
                }
                .frame(maxWidth: 560)
                .padding(24)
            }
        }
        .foregroundStyle(.white)
        .fullScreenCover(isPresented: $showingWorkspace) {
            TeamBrowser(url: workspace).ignoresSafeArea()
        }
        #if targetEnvironment(simulator)
        .task {
            if CommandLine.arguments.contains("--test-workspace") {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                showingWorkspace = true
            }
        }
        #endif
    }
}

private struct TeamBrowser: UIViewControllerRepresentable {
    let url: URL
    func makeUIViewController(context: Context) -> SFSafariViewController {
        SFSafariViewController(url: url)
    }
    func updateUIViewController(_ controller: SFSafariViewController, context: Context) {}
}
