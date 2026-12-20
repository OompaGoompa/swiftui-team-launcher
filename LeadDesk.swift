import SwiftUI
import Foundation
import Security
import LocalAuthentication
import UserNotifications

enum Team {
    static func setting(_ key:String) -> String? { Bundle.main.object(forInfoDictionaryKey:key) as? String }
    static let name = setting("TeamName") ?? "Fieldwork"
    static let regions = Bundle.main.object(forInfoDictionaryKey:"Regions") as? [String] ?? ["North","South","Other"]
    static let owners = Bundle.main.object(forInfoDictionaryKey:"Members") as? [String] ?? ["Riley","Casey"]
    static let stages = ["New","Drafted","Sent","Replied","Meeting","Quoted","Won","Lost","Bounced","Do not contact"]
    static let priorities = ["High","Medium","Low"]
    static func stamp(_ date:Date = Date()) -> String {
        let c = Calendar(identifier:.gregorian).dateComponents([.year,.month,.day], from:date)
        return String(format:"%04d-%02d-%02d",c.year ?? 0,c.month ?? 1,c.day ?? 1)
    }
    static func date(_ text:String) -> Date? {
        let parts = text.split(separator:"-").compactMap{Int($0)}
        guard parts.count == 3 else {return nil}
        return Calendar(identifier:.gregorian).date(from:DateComponents(year:parts[0],month:parts[1],day:parts[2],hour:9))
    }
    static func key()->String { (0..<4).map{_ in String(UInt32.random(in:0...UInt32.max))}.joined(separator:"-") }
}

struct Key: CodingKey {
    var stringValue:String
    var intValue:Int? {nil}
    init(_ name:String){stringValue=name}
    init?(stringValue:String){self.init(stringValue)}
    init?(intValue:Int){return nil}
}

struct Lead: Codable, Identifiable, Equatable {
    var fields:[String:String] = [:]
    var parents:[String] = []
    var archived=false
    subscript(_ k:String) -> String {
        get {fields[k] ?? ""}
        set {fields[k]=newValue}
    }
    var id:String { self["id"] }
    var rev:String { self["rev"] }
    var name:String { self["name"] }
    var blocked:Bool { self["block"]=="Yes" || self["stage"]=="Do not contact" }
    var follow:Bool { !archived && !blocked && !["Lost","Bounced"].contains(self["stage"]) && !self["date"].isEmpty }
    var due:Bool { follow && self["date"] <= Team.stamp() }
    var initials:String { name.split(separator:" ").prefix(2).compactMap{$0.first}.map{String($0)}.joined().uppercased() }
    var rank:Int { Team.priorities.firstIndex(of:self["priority"]) ?? 3 }
    init(owner:String, region:String?=nil) {
        let i=Team.owners.firstIndex(of:owner) ?? 0
        fields=["id":Team.key(),"owner":owner,"priority":"Medium","stage":"New","territory":region ?? Team.regions[i],"consent":"Unverified","block":"No"]
    }
    func revised(against other:Lead?=nil) -> Lead {
        var x=self
        for key in (other?.parents ?? []) + [rev, other?.rev ?? ""] where !key.isEmpty && !x.parents.contains(key) { x.parents.append(key) }
        x["rev"]=Team.key()
        x["changed"]=ISO8601DateFormatter().string(from:Date())
        x["name"]=name.trimmingCharacters(in:.whitespacesAndNewlines)
        if x.blocked { x["block"]="Yes"; x["date"]="" }
        return x
    }
    init(from decoder:Decoder) throws {
        let box=try decoder.container(keyedBy:Key.self)
        for k in box.allKeys {
            switch k.stringValue {
            case "archived": archived=try box.decode(Bool.self,forKey:k)
            case "parents": parents=try box.decode([String].self,forKey:k)
            default: fields[k.stringValue]=try box.decodeIfPresent(String.self,forKey:k) ?? ""
            }
        }
        guard !id.isEmpty, !rev.isEmpty, !name.isEmpty else {throw Failure("Incomplete team record.")}
    }
    func encode(to encoder:Encoder) throws {
        var box=encoder.container(keyedBy:Key.self)
        for (key,value) in fields { try box.encode(value,forKey:Key(key)) }
        try box.encode(parents,forKey:Key("parents"))
        try box.encode(archived,forKey:Key("archived"))
    }
}

struct Failure: LocalizedError {
    var errorDescription:String?
    init(_ text:String){errorDescription=text}
}
struct Reply:Decodable {
    let ok:Bool
    let owner:String?
    let version:Int?
    let records:[Lead]?
    let error:String?
}
struct Book:Codable {
    var owner:String
    var version = -1
    var team:[String:Lead]=[:]
    var pending:[String:Lead]=[:]
    var last:Date?
    var records:[Lead] { Array(team.merging(pending){_,p in p}.values) }
    var conflicts:[Lead] {
        pending.values.filter { x in
            guard let r=team[x.id] else { return false }
            return r.rev != x.rev && !x.parents.contains(r.rev)
        }.sorted{$0.name<$1.name}
    }
    var outgoing:[Lead] {
        let unresolved=Set(conflicts.map(\.id))
        return Array(pending.values.filter{!unresolved.contains($0.id)}.prefix(10))
    }
    mutating func merge(_ reply:Reply) throws {
        guard let v=reply.version,reply.owner==owner, v >= 0 else {throw Failure("Please reconnect your account.")}
        if let rows=reply.records {
            var full:[String:Lead]=[:]
            for row in rows { full[row.id]=row }
            guard full.count==rows.count, !rows.isEmpty else {throw Failure("Incomplete sync. Your local copy is unchanged.")}
            team=full
            for x in Array(pending.values) {
                if let r=full[x.id],r.rev==x.rev || r.parents.contains(x.rev) {pending.removeValue(forKey:x.id)}
            }
        } else if v != version {throw Failure("Refresh needed.")}
        version=v
        last=Date()
    }
}

enum Vault {
    private static var query:[String:Any] {[
        kSecClass as String:kSecClassGenericPassword,
        kSecAttrService as String:(Bundle.main.bundleIdentifier ?? "Leads")+".sync",
        kSecAttrAccount as String:"paired-phone"
    ]}
    static func read() -> String? {
        var q=query
        q[kSecReturnData as String]=true
        var item:CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary,&item)==errSecSuccess,let d=item as? Data else {return nil}
        return String(data:d,encoding:.utf8)
    }
    static func save(_ value:String)throws {
        let attrs:[String:Any]=[kSecValueData as String:Data(value.utf8),kSecAttrAccessible as String:kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        var status=SecItemUpdate(query as CFDictionary,attrs as CFDictionary)
        if status==errSecItemNotFound {status=SecItemAdd(query.merging(attrs){_,v in v} as CFDictionary,nil)}
        guard status==errSecSuccess else {throw Failure("Keychain unavailable (\(status)). Check the signing profile and try again.")}
    }
    static func remove(){SecItemDelete(query as CFDictionary)}
}

struct Message:Encodable {
    var op:String
    var token:String
    var code:String?
    var version:Int = -1
    var updates:[Lead]=[]
}
enum Remote {
    static func call(_ message:Message) async throws -> Reply {
        guard let url=URL(string:Team.setting("API") ?? ""),url.scheme=="https",url.host=="script.google.com" else { throw Failure("Install the configured team build.") }
        var req=URLRequest(url:url,cachePolicy:.reloadIgnoringLocalCacheData,timeoutInterval:35)
        req.httpMethod="POST"
        req.httpShouldHandleCookies=false
        req.setValue("application/json",forHTTPHeaderField:"Content-Type")
        req.httpBody=try JSONEncoder().encode(message)
        let (d,response)=try await URLSession(configuration:.ephemeral).data(for:req)
        guard (response as? HTTPURLResponse)?.statusCode==200,let r=try? JSONDecoder().decode(Reply.self,from:d) else {throw Failure("The server did not return lead data. Retrying shortly.")}
        return r
    }
}

@MainActor final class Desk: ObservableObject {
    @Published var book=Book(owner:"")
    @Published var connected=false
    @Published var busy=false
    @Published var status="Ready"
    @Published var errorMessage:String?
    @Published var edit:Lead?
    @Published var locked=UserDefaults.standard.bool(forKey:"lock")
    @Published var reminders=UserDefaults.standard.bool(forKey:"reminders")
    @Published var tab=0
    @Published var scope="All"
    @Published var region=""
    @Published var phase=""
    @Published var priority=""
    @Published var owner=""
    @Published var search=""
    @Published var archiveRequest:Lead?
    var demo=false
    private var authorizing=false
    private var scheduleTask:Task<Void,Never>?
    private var storage:URL {
        let root=FileManager.default.urls(for:.applicationSupportDirectory,in:.userDomainMask)[0]
        return root.appendingPathComponent("Leads-v2.json")
    }
    var rows:[Lead] {book.records.filter{!$0.archived}}
    var person:String { book.owner.isEmpty ? Team.owners[0] : book.owner }
    var due:[Lead] { rows.filter{$0.due}.sorted{$0["date"]<$1["date"]} }
    var summary:String {
        if busy {return "Syncing…"}
        if !book.conflicts.isEmpty {return "Review \(book.conflicts.count) conflicts"}
        if !book.pending.isEmpty {return "\(book.pending.count) waiting to sync"}
        return status
    }
    init(){
        #if targetEnvironment(simulator)
        if ProcessInfo.processInfo.arguments.contains("--demo") { sample(); return }
        #endif
        if FileManager.default.fileExists(atPath:storage.path) {
            do {
                book=try JSONDecoder().decode(Book.self,from:Data(contentsOf:storage))
                connected=Vault.read() != nil
                status="Saved on device"
            } catch { errorMessage="Could not open saved leads. Keep this installation and retry after unlocking the phone." }
        } else { Vault.remove() }
    }
    private func persist(_ next:Book)throws {
        if !demo {
            var folder=storage.deletingLastPathComponent()
            try FileManager.default.createDirectory(at:folder,withIntermediateDirectories:true)
            var flags=URLResourceValues()
            flags.isExcludedFromBackup=true
            try folder.setResourceValues(flags)
            try JSONEncoder().encode(next).write(to:storage,options:[.atomic,.completeFileProtection])
        }
        book=next
        schedule()
    }
    func show(_ filter:String="All",area:String="",stage:String="",level:String=""){
        scope=filter;region=area;phase=stage;priority=level;owner="";search="";tab=1
    }
    func add(){
        let area=tab==1 && !region.isEmpty ? region:nil
        let who=tab==1 && !owner.isEmpty ? owner:person
        var x=Lead(owner:who,region:area)
        if tab==1 && !priority.isEmpty{x["priority"]=priority}
        edit=x
    }
    func save(_ row:Lead,resolve:Bool=false) -> Bool {
        do {
            let current=book.pending[row.id] ?? book.team[row.id]
            guard current?.rev==row.rev || current==nil else {throw Failure("This lead changed. Copy any new notes and reopen it to review your teammate’s changes.")}
            let x=row.revised(against:resolve ? book.team[row.id]:nil)
            guard !x.name.isEmpty else {throw Failure("Enter a business name.")}
            guard try JSONEncoder().encode(x).count < 8700 else {throw Failure("This lead is too large. Shorten the notes.")}
            var next=book
            next.pending[x.id]=x
            try persist(next)
            edit=nil
            Task {await sync()}
            return true
        }catch{errorMessage=error.localizedDescription;return false}
    }
    func acceptRemote(_ local:Lead){
        var next=book
        next.pending.removeValue(forKey:local.id)
        do{try persist(next)}catch{errorMessage=error.localizedDescription}
    }
    func pair(_ input:String) async {
        guard !busy else{return}
        busy=true
        defer{busy=false}
        do {
            let code=input.filter{!$0.isWhitespace && $0 != "-"}.uppercased()
            guard code.count==24 else {throw Failure("Paste the complete 24-character code.")}
            let token=(0..<32).map{_ in String(format:"%02x",UInt8.random(in:0...255))}.joined()
            let reply=try await Remote.call(Message(op:"pair",token:token,code:code))
            guard reply.ok,let who=reply.owner,Team.owners.contains(who) else {throw Failure("Code expired or already used. Get a fresh code and try again.")}
            guard book.pending.isEmpty || who==book.owner else {throw Failure("Reconnect as \(book.owner) to keep your offline edits.")}
            var next=who==book.owner ? book:Book(owner:who)
            try next.merge(reply)
            try Vault.save(token)
            try persist(next)
            connected=true;status="Up to date"
        }catch{errorMessage=error.localizedDescription}
    }
    func sync() async {
        guard connected,!busy,!locked,!demo,let token=Vault.read() else{return}
        busy=true
        defer{busy=false}
        do {
            let patch=book.outgoing
            let reply=try await Remote.call(Message(op:"sync",token:token,version:book.version,updates:patch))
            guard reply.ok else {
                if reply.error=="auth" {connected=false;Vault.remove();throw Failure("Pair this phone again to resume syncing.")}
                throw Failure("Sync paused. Check any pending lead fields and try again.")
            }
            var next=book
            try next.merge(reply)
            if next.team != book.team || next.pending != book.pending || next.version != book.version {try persist(next)}
            else {book.last=next.last}
            status="Up to date"
            if !book.outgoing.isEmpty && !patch.isEmpty && !patch.allSatisfy({next.pending[$0.id]?.rev==$0.rev}) {Task{await sync()}}
        }catch{
            status=(error is URLError) ? "Offline · will retry" : error.localizedDescription
        }
    }
    func disconnect() async {
        guard !busy, book.pending.isEmpty,let token=Vault.read() else{return}
        busy=true
        defer{busy=false}
        do {
            let reply=try await Remote.call(Message(op:"revoke",token:token))
            guard reply.ok || reply.error=="auth" else {throw Failure("Could not disconnect. Try again.")}
            if FileManager.default.fileExists(atPath:storage.path){try FileManager.default.removeItem(at:storage)}
            Vault.remove()
            book=Book(owner:"");connected=false;tab=0;edit=nil;reminders=false
            UserDefaults.standard.set(false,forKey:"reminders")
            schedule()
        }catch{errorMessage=error.localizedDescription}
    }
    func unlock(setting:Bool?=nil) async {
        guard !authorizing else{return}
        authorizing=true
        defer{authorizing=false}
        let auth=LAContext()
        do{
            if try await auth.evaluatePolicy(.deviceOwnerAuthentication,localizedReason:"Protect your team’s leads") {
                if let enabled=setting {UserDefaults.standard.set(enabled,forKey:"lock"); objectWillChange.send()}
                locked=false
            }
        } catch {if setting != nil {errorMessage="Phone authentication was cancelled or unavailable."}}
    }
    func notify(_ enabled:Bool) async {
        let allowed:Bool
        if enabled {
            allowed=(try? await UNUserNotificationCenter.current().requestAuthorization(options:[.alert,.sound]))==true
        } else {allowed=false}
        if enabled && !allowed {errorMessage="Allow notifications in iPhone Settings to get follow-up reminders."}
        reminders=allowed
        UserDefaults.standard.set(allowed,forKey:"reminders")
        schedule()
    }
    func schedule(){
        guard !demo else{return}
        scheduleTask?.cancel()
        let center=UNUserNotificationCenter.current()
        center.removeAllPendingNotificationRequests()
        guard reminders && connected else{return}
        let upcoming=rows.filter{$0.follow && $0["owner"]==person && $0["date"]>=Team.stamp()}
        let dates=Dictionary(grouping:upcoming,by:{$0["date"]})
        scheduleTask=Task {
            for key in dates.keys.sorted().prefix(60) {
                guard !Task.isCancelled else{return}
                guard let date=Team.date(key),date>Date() else{continue}
                let c=UNMutableNotificationContent()
                c.title="Follow-ups today"
                c.body="\(dates[key]?.count ?? 0) due. Open \(Team.name) to review."
                c.sound = .default
                let parts=Calendar.current.dateComponents([.year,.month,.day,.hour],from:date)
                try? await center.add(UNNotificationRequest(identifier:key,content:c,trigger:UNCalendarNotificationTrigger(dateMatching:parts,repeats:false)))
            }
        }
    }
}

private let ink=Color(red:0.029,green:0.068,blue:0.126)
private let panel=Color(red:0.072,green:0.129,blue:0.202)
private let sea=Color(red:0.34,green:0.93,blue:0.78)
private let blue=Color(red:0.39,green:0.71,blue:1)
private let peach=Color(red:1,green:0.66,blue:0.43)
private let quiet=Color(red:0.65,green:0.73,blue:0.81)
private func hue(_ row:Lead) -> Color {[peach,blue,quiet,quiet][row.rank]}
private func dollars(_ value:Double)->String{value.formatted(.currency(code:"CAD").locale(Locale(identifier:"en_CA")).precision(.fractionLength(0...2)))}
private func total(_ list:[Lead],_ field:String)->Double { list.reduce(0){$0+(Double($1[field]) ?? 0)} }
private extension View {
    func card(_ fill:Color=panel) -> some View {
        padding(17).frame(maxWidth:.infinity,alignment:.leading).background(fill,in:RoundedRectangle(cornerRadius:21,style:.continuous))
    }
    func eyebrow()->some View{font(.caption.weight(.semibold)).tracking(1.3).foregroundStyle(quiet).textCase(.uppercase)}
    func primaryButton()->some View {font(.headline).frame(maxWidth:.infinity,minHeight:52).foregroundStyle(ink).background(sea,in:RoundedRectangle(cornerRadius:15))}
}
@main struct LeadDesk:App {
    @StateObject private var d=Desk()
    @Environment(\.scenePhase) var scene
    var body:some Scene{
        WindowGroup{
            ZStack {
                ink.ignoresSafeArea()
                if d.connected { Root().privacySensitive() }
                else { PairScreen() }
            }
            .sheet(item:$d.edit){ row in Editor(row:row).environmentObject(d).tint(sea).preferredColorScheme(.dark)
                .overlay{if d.locked || scene == .background {Shield().environmentObject(d)}} }
            .overlay {if d.locked || scene == .background {Shield()} }
            .environmentObject(d).tint(sea).preferredColorScheme(.dark)
            .alert("Team leads",isPresented:Binding(get:{d.errorMessage != nil && d.edit==nil},set:{if !$0 {d.errorMessage=nil}})){
                Button("OK"){d.errorMessage=nil}
            } message:{Text(d.errorMessage ?? "")}
            .onChange(of:scene){ phase in
                if phase == .background && UserDefaults.standard.bool(forKey:"lock"){d.locked=true}
            }
            .task(id:"\(scene == .active)-\(d.locked)-\(d.connected)") {
                guard scene == .active else{return}
                if d.locked {await d.unlock();return}
                guard d.connected else{return}
                while !Task.isCancelled {
                    await d.sync()
                    try? await Task.sleep(nanoseconds:15_000_000_000)
                }
            }
        }
    }
}
private struct Shield:View {
    @EnvironmentObject var d:Desk
    var body:some View{
        ZStack{
            ink.ignoresSafeArea()
            VStack(spacing:24){
                Image(systemName:"lock.shield.fill").font(.system(size:65)).foregroundStyle(sea)
                Text(Team.name).font(.largeTitle.bold())
                Button("Unlock"){Task{await d.unlock()}}.buttonStyle(.borderedProminent)
            }
        }
    }
}
private struct PairScreen:View {
    @EnvironmentObject var d:Desk
    @State private var code=""
    var body:some View{
        ScrollView{
            VStack(alignment:.leading,spacing:23){
                Label(Team.name,systemImage:"shield.lefthalf.filled").font(.title2.bold()).foregroundStyle(sea)
                Spacer(minLength:38)
                Text("Connect this iPhone").font(.largeTitle.bold())
                Text("Sign in with your work account, copy the one-time code, then come back here.").foregroundStyle(quiet)
                if let s=Team.setting("PairURL"),let url=URL(string:s),url.scheme=="https" {
                    Link(destination:url){Label("Get pairing code",systemImage:"arrow.up.right.square").primaryButton()}
                }else {Text("This build needs a workspace configuration.")}
                VStack(alignment:.leading,spacing:16){
                    Text("Pairing code").eyebrow()
                    SecureField("Paste code",text:$code).autocorrectionDisabled().textInputAutocapitalization(.characters)
                        .padding(.vertical,6)
                    Divider()
                    Button{Task{await d.pair(code)}}label:{
                        HStack{Text(d.busy ? "Connecting…":"Connect").bold();Spacer();Image(systemName:"arrow.right")}
                            .frame(minHeight:42)
                    }.disabled(code.isEmpty || d.busy)
                }.card()
                Label("One active phone per account. You can disconnect it from the pairing page.",systemImage:"lock.fill")
                    .font(.footnote).foregroundStyle(quiet)
            }.padding(24)
        }
    }
}
private struct Root:View{
    @EnvironmentObject var d:Desk
    var body:some View{
        TabView(selection:$d.tab){
            Dashboard().tabItem{Label("Dashboard",systemImage:"square.grid.2x2.fill")}.tag(0)
            LeadList().tabItem{Label("Leads",systemImage:"person.2.fill")}.tag(1)
            Regions().tabItem{Label("Regions",systemImage:"map.fill")}.tag(2)
            Pipeline().tabItem{Label("Pipeline",systemImage:"chart.bar.fill")}.tag(3)
            SettingsView().tabItem{Label("Settings",systemImage:"gearshape.fill")}.tag(4)
        }
        .confirmationDialog(d.archiveRequest?.archived==true ? "Restore lead?" : "Archive lead for the team?",isPresented:Binding(get:{d.archiveRequest != nil},set:{if !$0{d.archiveRequest=nil}}),titleVisibility:.visible,presenting:d.archiveRequest){ row in
            Button(row.archived ? "Restore":"Archive",role:row.archived ? nil:.destructive){
                var x=row;x.archived.toggle();_ = d.save(x)
            }
            Button("Cancel",role:.cancel){}
        }message:{row in Text(row.name)}
    }
}
private struct Header:View {
    @EnvironmentObject var d:Desk
    var title:String
    var body:some View{
        HStack{
            VStack(alignment:.leading,spacing:6){
                Text(title).font(.largeTitle.bold()).lineLimit(1).minimumScaleFactor(0.72)
                Button{d.tab=4}label:{
                    HStack(spacing:6){
                        Circle().fill(d.status=="Up to date" && d.book.pending.isEmpty ? sea:peach).frame(width:7,height:7)
                        Text(d.summary).font(.caption.weight(.medium)).foregroundStyle(quiet).lineLimit(1)
                    }
                }
            }
            Spacer()
            Button{d.add()}label:{Image(systemName:"plus").font(.title3.bold()).foregroundStyle(ink).frame(width:46,height:46).background(sea,in:Circle())}.accessibilityLabel("Add lead")
        }.padding(.top,8)
    }
}
private struct Page<Content:View>:View{
    @EnvironmentObject var d:Desk
    var title:String
    @ViewBuilder var content:()->Content
    var body:some View{
        ScrollView{
            VStack(alignment:.leading,spacing:18){
                Header(title:title)
                content()
            }.padding(.horizontal,19).padding(.bottom,38)
        }.background(ink).refreshable{await d.sync()}.buttonStyle(.plain)
    }
}
private struct Row:View {
    var row:Lead
    var body:some View {
        HStack(spacing:12){
            Text(row.initials).font(.subheadline.bold()).foregroundStyle(sea)
                .frame(width:43,height:43).background(sea.opacity(0.12),in:RoundedRectangle(cornerRadius:14))
            VStack(alignment:.leading,spacing:5){
                Text(row.name).font(.subheadline.weight(.semibold)).lineLimit(2).multilineTextAlignment(.leading)
                Text([row["town"],row.blocked ? "Do not contact":row["stage"]].filter{!$0.isEmpty}.joined(separator:" · "))
                    .foregroundStyle(quiet).font(.caption).lineLimit(1)
            }
            Spacer(minLength:4)
            VStack(alignment:.trailing,spacing:5){
                Text(row["priority"]).foregroundStyle(hue(row)).font(.caption.bold())
                if row.follow,let date=Team.date(row["date"]){
                    Text(date,format:.dateTime.month(.abbreviated).day()).font(.caption2).foregroundStyle(row.due ? peach:quiet)
                }
            }
            Image(systemName:"chevron.right").font(.caption2.bold()).foregroundStyle(quiet)
        }.frame(maxWidth:.infinity,alignment:.leading).padding(.vertical,10).contentShape(Rectangle())
    }
}
private struct Metric:View{
    let value:String
    let label:String
    let icon:String
    var color:Color=sea
    var body:some View {
        VStack(alignment:.leading,spacing:9){
            Image(systemName:icon).foregroundStyle(color).font(.title3)
            Text(value).font(.system(.title,design:.rounded,weight:.bold)).minimumScaleFactor(0.55).lineLimit(1)
            Text(label).font(.subheadline).foregroundStyle(quiet)
        }.card()
    }
}
private struct Dashboard:View {
    @EnvironmentObject var d:Desk
    var won:[Lead]{d.rows.filter{$0["stage"]=="Won"}}
    var body:some View {
        Page(title:"Hi, \(d.person)"){
            VStack(alignment:.leading,spacing:16){
                HStack{
                    Label(Team.name,systemImage:"shield.lefthalf.filled").font(.subheadline.bold()).foregroundStyle(sea)
                    Spacer()
                    Text(Date(),format:.dateTime.weekday(.abbreviated).month(.abbreviated).day()).font(.caption.weight(.medium))
                }
                Button{d.show("Due")}label:{
                    HStack{
                        VStack(alignment:.leading,spacing:3){
                            Text("\(d.due.count)").font(.system(size:53,weight:.bold,design:.rounded))
                            Text("Follow-ups due").font(.headline)
                        }
                        Spacer()
                        Image(systemName:d.due.isEmpty ? "checkmark.circle":"arrow.up.right.circle")
                            .font(.system(size:45,weight:.light)).foregroundStyle(sea)
                    }.contentShape(Rectangle())
                }
                Divider()
                HStack {
                    Text("\(won.count) won")
                    Spacer()
                    Text("\(dollars(total(won,"sales"))) sales").lineLimit(1).minimumScaleFactor(0.6)
                    Spacer()
                    Text("\(dollars(total(won,"monthly")))/mo").lineLimit(1).minimumScaleFactor(0.6)
                }.font(.caption.weight(.semibold))
            }.padding(21).background(LinearGradient(colors:[Color(red:0.055,green:0.28,blue:0.30),panel],startPoint:.topLeading,endPoint:.bottomTrailing),in:RoundedRectangle(cornerRadius:25))
            HStack(spacing:12){
                Button{d.show()}label:{Metric(value:"\(d.rows.count)",label:"Active leads",icon:"person.2.fill")}
                Button{d.show(level:"High")}label:{Metric(value:"\(d.rows.filter{$0.rank==0}.count)",label:"High priority",icon:"flag.fill",color:peach)}
            }
            if !d.book.conflicts.isEmpty {
                Button{d.tab=4}label:{Label("Review conflicting edits",systemImage:"exclamationmark.triangle").foregroundStyle(peach).card()}
            }
            HStack{
                Text(d.due.isEmpty ? "Next up":"Due first").font(.title3.bold())
                Spacer()
                Button("See all"){d.show(d.due.isEmpty ? "All":"Due")}.font(.subheadline.bold()).foregroundStyle(sea)
            }
            let next=d.rows.filter{!$0.blocked && !["Won","Lost","Bounced"].contains($0["stage"])}.sorted{a,b in
                let left=a.follow ? a["date"]:"z",right=b.follow ? b["date"]:"z"
                return left==right ? (a.rank,a.name)<(b.rank,b.name):left<right
            }
            let top=Array((d.due.isEmpty ? next:d.due).prefix(5))
            if top.isEmpty {Text("No open tasks. Add a lead with +.").foregroundStyle(quiet).card()}
            else {
                VStack(spacing:0){ ForEach(top){x in
                    Button{d.edit=x}label:{Row(row:x)}
                    if x.id != top.last?.id {Divider()}
                }}.card()
            }
        }
    }
}
private struct Filter:View{
    let label:String
    let options:[String]
    @Binding var selection:String
    var body:some View{
        Menu{
            Button("Any \(label.lowercased())"){selection=""}
            ForEach(options,id:\.self){x in Button(x){selection=x}}
        }label:{
            HStack(spacing:7){Text(selection.isEmpty ? label:selection);Image(systemName:"chevron.down").font(.caption2.bold())}
                .font(.subheadline.weight(.medium)).padding(.horizontal,13).frame(height:38).foregroundStyle(selection.isEmpty ? Color.white:ink)
                .background(selection.isEmpty ? panel:sea,in:Capsule())
        }
    }
}
private struct LeadList:View{
    @EnvironmentObject var d:Desk
    @State var order="Priority"
    var result:[Lead] {
        let q=d.search.trimmingCharacters(in:.whitespacesAndNewlines)
        let filtered=d.book.records.filter{x in
            if x.archived != (d.scope=="Archive") {return false}
            if d.scope=="Due" && !x.due || d.scope=="Follow-ups" && !x.follow {return false}
            if !d.owner.isEmpty && d.owner != x["owner"] || !d.region.isEmpty && d.region != x["territory"] {return false}
            if !d.phase.isEmpty && d.phase != x["stage"] || !d.priority.isEmpty && d.priority != x["priority"] {return false}
            return q.isEmpty || x.fields.values.contains{$0.localizedCaseInsensitiveContains(q)}
        }
        return filtered.sorted{a,b in
            if order=="Name" {return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedAscending}
            if order=="Recently edited" {return a["changed"]>b["changed"]}
            if order=="Follow-up" || d.scope=="Due" || d.scope=="Follow-ups" {
                let first=a.follow ? a["date"]:"z",last=b.follow ? b["date"]:"z"
                if first != last {return first<last}
            }
            return (a.rank,a.name)<(b.rank,b.name)
        }
    }
    var body:some View{
        let list=result
        VStack(alignment:.leading,spacing:14){
            Header(title:d.scope=="All" ? "Leads":d.scope).padding(.horizontal,19)
            HStack{
                Image(systemName:"magnifyingglass").foregroundStyle(quiet)
                TextField("Search leads, towns or notes",text:$d.search).autocorrectionDisabled()
                if !d.search.isEmpty{Button{d.search=""}label:{Image(systemName:"xmark.circle.fill")}}
            }.padding(13).background(panel,in:RoundedRectangle(cornerRadius:15)).padding(.horizontal,19)
            ScrollView(.horizontal,showsIndicators:false){
                HStack{
                    Filter(label:"Region",options:Team.regions,selection:$d.region)
                    Filter(label:"Priority",options:Team.priorities,selection:$d.priority)
                    Filter(label:"Owner",options:Team.owners,selection:$d.owner)
                    Filter(label:"Stage",options:Team.stages,selection:$d.phase)
                }.padding(.horizontal,19)
            }
            HStack{
                Menu{
                    ForEach(["All","Due","Follow-ups","Archive"],id:\.self){s in Button(s){d.scope=s}}
                }label:{Label("\(list.count) · \(d.scope)",systemImage:"line.3.horizontal.decrease.circle")}
                Spacer()
                Button("Reset"){d.show();order="Priority"}.foregroundStyle(quiet)
                Menu{
                    Picker("Order",selection:$order){ForEach(["Priority","Name","Recently edited","Follow-up"],id:\.self){Text($0)}}
                }label:{Image(systemName:"arrow.up.arrow.down").frame(width:40,height:32)}.accessibilityLabel("Sort")
            }.font(.subheadline.weight(.medium)).padding(.horizontal,19)
            List{
                if list.isEmpty {Text("No matches. Try resetting your filters.").foregroundStyle(quiet).listRowBackground(Color.clear)}
                ForEach(list){ x in
                    Button{d.edit=x}label:{Row(row:x)}.buttonStyle(.plain)
                        .listRowBackground(ink).listRowSeparatorTint(panel)
                        .swipeActions(edge:.leading){ Button("Edit"){d.edit=x}.tint(blue) }
                        .swipeActions(edge:.trailing,allowsFullSwipe:false){
                            Button(x.archived ? "Restore":"Archive"){d.archiveRequest=x}.tint(x.archived ? .green:.orange)
                        }
                }
            }.listStyle(.plain).scrollContentBackground(.hidden).scrollDismissesKeyboard(.immediately).refreshable{await d.sync()}
        }.background(ink)
    }
}
private struct Regions:View{
    @EnvironmentObject var d:Desk
    var body:some View{
        Page(title:"Regions"){
            Text("Team territories").eyebrow()
            ForEach(Team.regions,id:\.self){r in
                let list=d.rows.filter{$0["territory"]==r}
                let accent=r==Team.regions.first ? sea:blue
                Button {d.show(area:r)}label:{
                    VStack(alignment:.leading,spacing:15){
                        HStack{
                            Image(systemName:"mappin.and.ellipse").font(.title2).foregroundStyle(accent)
                            Text(r.replacingOccurrences(of:"/",with:" / ")).font(.headline)
                            Spacer();Image(systemName:"arrow.up.right").foregroundStyle(accent)
                        }
                        HStack(alignment:.firstTextBaseline){
                            Text("\(list.count)").font(.largeTitle.bold())
                            Text("leads").foregroundStyle(quiet)
                            Spacer()
                            Text("\(list.filter{$0.due}.count) due").foregroundStyle(quiet)
                        }
                        ProgressView(value:Double(list.count),total:Double(max(1,d.rows.count))).tint(accent)
                        HStack{
                            ForEach(Team.owners,id:\.self){who in
                                Text("\(who)  \(list.filter{$0["owner"]==who}.count)")
                                Spacer()
                            }
                        }.font(.caption.weight(.medium)).foregroundStyle(quiet)
                    }.card()
                }
            }
        }
    }
}
private struct Pipeline:View{
    @EnvironmentObject var d:Desk
    var body:some View{
        Page(title:"Pipeline"){
            HStack{
                Metric(value:dollars(total(d.rows.filter{$0["stage"]=="Quoted"},"quote")),label:"Quoted",icon:"doc.text.fill",color:blue)
                Metric(value:dollars(total(d.rows.filter{$0["stage"]=="Won"},"sales")),label:"Won sales",icon:"checkmark.seal.fill")
            }
            Text("Leads by stage").eyebrow()
            VStack(spacing:22){
                ForEach(Team.stages,id:\.self){stage in
                    let count=d.rows.filter{$0["stage"]==stage}.count
                    Button{d.show(stage:stage)}label:{
                        VStack(spacing:10){
                            HStack{Text(stage);Spacer();Text("\(count)").bold();Image(systemName:"chevron.right").font(.caption).foregroundStyle(quiet)}
                            ProgressView(value:Double(count),total:Double(max(1,d.rows.count))).tint(stage=="Won" ? sea:(["Lost","Bounced","Do not contact"].contains(stage) ? peach:blue))
                        }.contentShape(Rectangle())
                    }
                }
            }.card()
        }
    }
}

private struct Editor:View {
    @EnvironmentObject var d:Desk
    @Environment(\.dismiss) var dismiss
    @State var row:Lead
    @State var duplicate=""
    @State var showDuplicate=false
    func bind(_ key:String)->Binding<String>{Binding(get:{row[key]},set:{row[key]=$0})}
    func pick(_ label:String,_ key:String,_ values:[String])->some View {
        Picker(label,selection:bind(key)){ForEach(values,id:\.self){Text($0).tag($0)}}
    }
    func field(_ label:String,_ key:String,_ kind:UIKeyboardType = .default)->some View {
        VStack(alignment:.leading,spacing:4){
            Text(label).font(.caption).foregroundStyle(quiet)
            TextField(label,text:bind(key),axis:.vertical).lineLimit(1...7).keyboardType(kind)
                .textInputAutocapitalization(kind == .default ? .sentences:.never)
        }
    }
    func day(_ name:String,_ key:String)->some View {
        Group{
            Toggle(name,isOn:Binding(get:{!row[key].isEmpty},set:{row[key]=$0 ? Team.stamp():""}))
            if !row[key].isEmpty {
                DatePicker("Date",selection:Binding(get:{Team.date(row[key]) ?? Date()},set:{row[key]=Team.stamp($0)}),displayedComponents:.date)
            }
        }
    }
    var mail:URL?{
        let s=row["email"].trimmingCharacters(in:.whitespacesAndNewlines)
        guard s.range(of:"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$",options:.regularExpression) != nil else{return nil}
        return URL(string:"mailto:"+s)
    }
    var phone:URL?{
        let digits=row["phone"].filter{$0.isNumber}
        guard (7...15).contains(digits.count) else{return nil}
        return URL(string:"tel:"+(row["phone"].hasPrefix("+") ? "+":"")+digits)
    }
    var website:URL?{
        let s=row["website"].trimmingCharacters(in:.whitespacesAndNewlines)
        if s.isEmpty || s.contains(" "){return nil}
        let u=URL(string:s.contains("://") ? s:"https://"+s)
        guard let host=u?.host,host.contains("."),["https","http"].contains(u?.scheme ?? "") else{return nil}
        return u
    }
    var invalidMoney:Bool{
        ["monthly","sales","estimate","quote"].contains{key in
            !row[key].isEmpty && row[key].range(of:"^[0-9]+([.][0-9]{1,2})?$",options:.regularExpression)==nil
        }
    }
    func submit(){
        if invalidMoney{d.errorMessage="Use positive CAD amounts with up to two decimals.";return}
        if let x=d.book.records.first(where:{$0.id != row.id && ($0.name.lowercased()==row.name.trimmingCharacters(in:.whitespaces).lowercased() || (row["email"].contains("@") && $0["email"].lowercased()==row["email"].lowercased()))}){
            duplicate=x.name;showDuplicate=true
        }else{_=d.save(row)}
    }
    var body:some View{
        NavigationStack{
            Form{
                Section("Business"){
                    field("Business name","name")
                    field("Contact first name","contact")
                    if row.blocked { Label("Do not contact",systemImage:"hand.raised.fill").foregroundStyle(peach) }
                    else if mail != nil || phone != nil || website != nil {
                        HStack{
                            if let tel=phone {Link(destination:tel){Label("Call",systemImage:"phone.fill")};Spacer()}
                            if let url=mail {Link(destination:url){Label("Email",systemImage:"envelope.fill")};Spacer()}
                            if let url=website {Link(destination:url){Label("Web",systemImage:"globe")}}
                        }.font(.subheadline.bold()).buttonStyle(.borderless).frame(minHeight:34)
                    }
                    if !row.blocked && !row.archived { LibraryButton(lead:row) }
                    Picker("Priority",selection:bind("priority")){ForEach(Team.priorities,id:\.self){Text($0).tag($0)}}.pickerStyle(.segmented)
                    pick("Stage","stage",Team.stages)
                    pick("Owner","owner",Team.owners)
                    pick("Region","territory",Team.regions)
                }.listRowBackground(panel)
                Section("Follow-up"){
                    Toggle("Do not contact",isOn:Binding(get:{row.blocked},set:{row["block"]=$0 ? "Yes":"No"})).disabled(row["stage"]=="Do not contact")
                    if !row.blocked {day("Set follow-up","date");field("Next action","action")}
                    field("Conversation notes","notes")
                }.listRowBackground(panel)
                Section("Contact"){
                    field("Phone","phone",.phonePad);field("Email or contact method","email",.emailAddress)
                    field("Website","website",.URL);field("Town","town");field("Industry","type");field("Language","language")
                }.listRowBackground(panel)
                Section{
                    DisclosureGroup("Outreach history"){
                        field("Consent basis","consent")
                        day("First contact","first");day("Last contact","last")
                        field("Response","response");field("Why it fits","fit")
                    }
                    DisclosureGroup("Sales · CAD"){
                        field("Service","service");field("Estimate","estimate",.decimalPad)
                        field("Quote","quote",.decimalPad);field("One-time won","sales",.decimalPad)
                        field("Monthly","monthly",.decimalPad);field("Reason lost","loss")
                    }
                }.listRowBackground(panel)
                if !row.rev.isEmpty {
                    Button(row.archived ? "Restore lead":"Archive lead"){ row.archived.toggle();if !d.save(row){row.archived.toggle()} }
                        .foregroundStyle(row.archived ? sea:peach).listRowBackground(panel)
                }
            }
            .scrollContentBackground(.hidden).background(ink)
            .navigationTitle(row.rev.isEmpty ? "New lead":"Lead details").navigationBarTitleDisplayMode(.inline)
            .toolbar{
                ToolbarItem(placement:.cancellationAction){Button("Cancel"){dismiss()}}
                ToolbarItem(placement:.confirmationAction){Button("Save"){submit()}.disabled(row.name.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty)}
            }
            .alert("Possible duplicate",isPresented:$showDuplicate){
                Button("Save separately"){_=d.save(row)}
                Button("Cancel",role:.cancel){}
            }message:{Text("\(duplicate) has the same name or email.")}
            .alert("Couldn’t save",isPresented:Binding(get:{d.errorMessage != nil},set:{if !$0{d.errorMessage=nil}})){
                Button("OK"){d.errorMessage=nil}
            }message:{Text(d.errorMessage ?? "")}
        }.interactiveDismissDisabled()
        #if targetEnvironment(simulator)
        .task {
            if ProcessInfo.processInfo.arguments.contains("--edit"){await readyForCapture("Editor")}
        }
        #endif
    }
}
private struct Conflict:View {
    @EnvironmentObject var d:Desk
    var mine:Lead
    var other:Lead
    var differences:[String]{
        Set(mine.fields.keys).union(other.fields.keys).subtracting(["changed","rev","id"]).filter{mine[$0] != other[$0]}.sorted()
    }
    var body:some View {
        VStack(alignment:.leading,spacing:12){
            Text(mine.name).font(.headline)
            Text("Choose which full record to keep.").font(.footnote).foregroundStyle(quiet)
            ForEach(differences,id:\.self){key in
                Text(key.capitalized).eyebrow()
                Text("Phone · \(mine[key].isEmpty ? "—":mine[key])")
                Text("Team · \(other[key].isEmpty ? "—":other[key])").foregroundStyle(quiet)
            }
            if mine.archived != other.archived {Text(mine.archived ? "Archived on phone":"Archived by team")}
            HStack{
                Button("Keep phone"){_=d.save(mine,resolve:true)}.buttonStyle(.bordered)
                Button("Keep team"){d.acceptRemote(mine)}.buttonStyle(.bordered)
            }
        }.card()
    }
}
private struct SettingsView:View{
    @EnvironmentObject var d:Desk
    @State var leave=false
    @AppStorage("lock") var lock=false
    var body:some View{
        Page(title:"Settings"){
            HStack{
                Image(systemName:"person.crop.circle.fill").font(.largeTitle).foregroundStyle(sea)
                VStack(alignment:.leading){Text(d.person).font(.title2.bold());Text(Team.name).foregroundStyle(quiet)}
            }.card()
            LibraryButton().card()
            VStack(alignment:.leading,spacing:12){
                Text("Team sync").eyebrow()
                Text(d.status).font(.headline)
                if let t=d.book.last {Text("Last checked \(t.formatted(date:.abbreviated,time:.shortened))").font(.caption).foregroundStyle(quiet)}
                Text("\(d.book.pending.count) unsynced · \(d.book.conflicts.count) to review").font(.footnote)
                Button{Task{await d.sync()}}label:{Label("Sync now",systemImage:"arrow.triangle.2.circlepath").foregroundStyle(sea).frame(minHeight:40)}.disabled(d.busy)
                Text("Refreshes every 15 seconds while open. Offline edits stay on this phone until they sync.").font(.footnote).foregroundStyle(quiet)
            }.card()
            ForEach(d.book.conflicts){x in if let y=d.book.team[x.id] {Conflict(mine:x,other:y)}}
            VStack(alignment:.leading,spacing:13){
                Toggle("Face ID or passcode",isOn:Binding(get:{lock},set:{v in Task{await d.unlock(setting:v)}}))
                Divider()
                Toggle("Follow-up reminders",isOn:Binding(get:{d.reminders},set:{v in Task{await d.notify(v)}}))
                Text("Your assigned leads at 9 AM local time, based on the latest sync.").font(.caption).foregroundStyle(quiet)
            }.card()
            Button{d.show("Archive")}label:{Label("Archived leads",systemImage:"archivebox").card()}
            Button("Disconnect this iPhone"){leave=true}.foregroundStyle(peach).disabled(d.busy || !d.book.pending.isEmpty)
            Text("Version 2.1 · Native iPhone").font(.caption).foregroundStyle(quiet)
        }.confirmationDialog("Revoke this phone and remove its saved copy?",isPresented:$leave,titleVisibility:.visible){
            Button("Disconnect",role:.destructive){Task{await d.disconnect()}}
        }
    }
}
#if targetEnvironment(simulator)
extension Desk {
    func sample(){
        demo=true;connected=true;locked=false;status="Up to date"
        book.owner=Team.owners[0]
        let names=["Juniper Dental","Harbour Studio","Summit Advisory","Oakline Works","Atlas Marine","Pine & Finch","Cedar Print","Horizon Coffee","Lumen Design","Bayside Books","Aster Consulting","West Park Optics"]
        for i in 0..<names.count {
            var x=Lead(owner:Team.owners[i%2])
            x["name"]=names[i];x["priority"]=Team.priorities[i%3]
            x["stage"]=Team.stages[i%8];x["town"]=i%2==0 ? "Hillcrest":"Riverside"
            x["phone"]="555-555-0123";x["email"]="hello@example.org";x["website"]="example.org"
            if i<3{x["date"]=Team.stamp()}
            x["monthly"]="195";x["sales"]="2400";x["quote"]="1500"
            x=x.revised();book.team[x.id]=x
        }
        let args=ProcessInfo.processInfo.arguments
        if args.contains("--edit"){edit=book.records.first{$0.name==names[0]}}
        if let i=args.firstIndex(of:"--demo"),i+1<args.count {tab=Int(args[i+1]) ?? 0}
        do{
            let old=book.records[0]
            let saved=try JSONEncoder().encode(book)
            var b=try JSONDecoder().decode(Book.self,from:saved)
            precondition(b.team==book.team)
            var a=old;a["block"]="Yes";a["date"]=Team.stamp();a=a.revised()
            precondition(!a.follow && a["date"].isEmpty)
            b.pending[a.id]=a
            var c=old;c["notes"]="new";c=c.revised()
            try b.merge(Reply(ok:true,owner:b.owner,version:2,records:[c],error:nil))
            precondition(b.conflicts.count==1 && b.outgoing.isEmpty)
            let merged=a.revised(against:c);b.pending[a.id]=merged
            precondition(b.outgoing.count==1)
            try b.merge(Reply(ok:true,owner:b.owner,version:3,records:[merged],error:nil))
            precondition(b.pending.isEmpty && b.conflicts.isEmpty)
        }catch{fatalError(error.localizedDescription)}
    }
}
#endif

import UIKit

private struct Letter:Decodable {
    let title:String
    let subject:String
    let body:String
}
private struct Outreach:Decodable, Identifiable {
    let id:String
    let group:Int
    let en:Letter
    let fr:Letter
    func letter(_ french:Bool)->Letter {french ? fr:en}
}
private struct Letters:Decodable {
    let templates:[Outreach]
    let addresses:[String:String]
    let mailing:String
    let website:String
    static let shared:Letters = {
        if let url=Bundle.main.url(forResource:"Mail",withExtension:"json"),
           let data=try? Data(contentsOf:url), let result=try? JSONDecoder().decode(Letters.self,from:data) {return result}
        #if targetEnvironment(simulator)
        let names=[("First introduction","Premier contact"),("Website checkup","Bilan du site Web"),("Monthly support","Soutien mensuel"),("Email protection","Protection de la messagerie"),("Privacy review","Confidentialité"),("Team training","Formation de l’équipe"),("Follow-up","Suivi")]
        let list=names.enumerated().map { i,pair in
            Outreach(id:String(i),group:i,
                en:Letter(title:pair.0,subject:"A question about your website",body:"We help small businesses decide what to fix first on their websites.\n\nWould a sample report be useful to your team?"),
                fr:Letter(title:pair.1,subject:"Une question sur votre site Web",body:"Nous aidons les PME à déterminer quelles améliorations apporter en priorité à leur site Web.\n\nAimeriez-vous recevoir un exemple de rapport à partager avec votre équipe?"))
        }
        return Letters(templates:list,addresses:["Riley":"riley@example.org"],mailing:"123 Example St, Sample City",website:"example.org")
        #else
        return Letters(templates:[],addresses:[:],mailing:"",website:"")
        #endif
    }()
}
private struct Draft {
    var id=""
    var name=""
    var company=""
    var email=""
    var note=""
    var rev=""
    init(_ x:Lead?=nil){
        if let x=x {id=x.id;company=x.name;name=x["contact"];email=x["email"];rev=x.rev}
    }
    static func clean(_ s:String)->String {
        s.components(separatedBy:.newlines).joined(separator:" ").trimmingCharacters(in:.whitespacesAndNewlines)
    }
    static func valid(_ email:String)->Bool {
        email.range(of:"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$",options:.regularExpression) != nil
    }
    var address:String {Self.clean(email)}
    func subject(_ text:Letter)->String{
        let business=Self.clean(company)
        return text.subject+(business.isEmpty ? "":" — "+business)
    }
    func body(_ text:Letter, french:Bool, person:String)->String{
        let who=Self.clean(name)
        let hello=(french ? "Bonjour":"Hi")+(who.isEmpty ? "":" "+who)+","
        let catalog=Letters.shared
        let signature=[french ? "Merci,":"Thanks,",person+" · "+Team.name,catalog.addresses[person] ?? "",catalog.website,catalog.mailing].filter{!$0.isEmpty}.joined(separator:"\n")
        let stop=french ? "Pour ne plus recevoir de courriels de notre part, répondez « Désabonnement »." : "To stop receiving emails from us, reply “Unsubscribe”."
        return [hello,note.trimmingCharacters(in:.whitespacesAndNewlines),text.body,signature,stop].filter{!$0.isEmpty}.joined(separator:"\n\n")
    }
    func link(subject:String,body:String)->URL?{
        guard Self.valid(address) else {return nil}
        let allowed=CharacterSet(charactersIn:"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
        func escape(_ s:String)->String {s.addingPercentEncoding(withAllowedCharacters:allowed) ?? ""}
        let recipient=escape(address).replacingOccurrences(of:"%40",with:"@")
        let content=body.replacingOccurrences(of:"\n",with:"\r\n")
        return URL(string:"mailto:"+recipient+"?subject="+escape(Self.clean(subject))+"&body="+escape(content))
    }
    func unavailable(_ book:Book)->Bool{
        if !id.isEmpty && !rev.isEmpty {
            guard let r=book.pending[id] ?? book.team[id],!r.blocked,!r.archived,r.rev==rev else{return true}
            if let remote=book.team[id],remote.blocked || remote.archived {return true}
        }
        let key=address.lowercased()
        if key.isEmpty{return false}
        return [book.team,book.pending].contains { source in
            source.values.contains { row in row.blocked && Self.clean(row["email"]).lowercased()==key }
        }
    }
}
private struct LibraryButton:View {
    @State private var presented=false
    var lead:Lead?=nil
    init(lead:Lead?=nil){self.lead=lead}
    var body:some View{
        Button{presented=true}label:{
            HStack(spacing:13){
                Image(systemName:"envelope.open.fill").font(.title3).foregroundStyle(sea)
                VStack(alignment:.leading,spacing:4){
                    Text("Email templates").font(.headline).foregroundStyle(.white)
                    Text("English  /  Français (Canada)").font(.caption).foregroundStyle(quiet)
                }
                Spacer()
                Image(systemName:"chevron.right").font(.caption.bold()).foregroundStyle(quiet)
            }.contentShape(Rectangle())
        }
        .sheet(isPresented:$presented){MailLibrary(initial:lead)}
        #if targetEnvironment(simulator)
        .task {
            guard ProcessInfo.processInfo.arguments.contains("--tour") else{return}
            await readyForCapture("Settings")
            presented=true
        }
        #endif
    }
}

private struct MailLibrary:View {
    @EnvironmentObject var d:Desk
    @Environment(\.dismiss) var dismiss
    @Environment(\.openURL) var openURL
    @Environment(\.scenePhase) var scene
    @State private var french=false
    @State private var draft=Draft()
    @State private var chosen:Outreach?
    @State private var selecting=false
    @State private var query=""
    @State private var leadQuery=""
    @State private var copied=""
    @State private var copyID=UUID()
    @State private var failed=false
    @State private var initialized=false
    var initial:Lead?
    init(initial:Lead?){self.initial=initial}
    let library=Letters.shared
    var groups:[String]{
        french ? ["Premier contact","Site Web","Suivi mensuel","Courriel et accès","Applications et confidentialité","Préparation de l’équipe","Relances"] : ["Introductions","Website security","Monthly plans","Email & access","Apps & privacy","Team readiness","Follow-ups"]
    }
    func setLead(_ r:Lead?){
        draft=Draft(r)
        let l=r?["language"].lowercased() ?? ""
        if ["fr","fr-ca","french","français"].contains(l) {french=true}
        if ["en","english","anglais"].contains(l) {french=false}
        selecting=false;leadQuery="";copied=""
    }
    func copy(_ text:String,_ label:String){
        UIPasteboard.general.string=text
        copied=label
        let tag=UUID();copyID=tag
        UIAccessibility.post(notification:.announcement,argument:french ? "Copié":"Copied")
        DispatchQueue.main.asyncAfter(deadline:.now()+1.6){if copyID==tag {copied=""}}
    }
    var top:some View {
        VStack(spacing:12){
            HStack{
                if selecting || chosen != nil {
                    Button{
                        if selecting {selecting=false;leadQuery=""} else {chosen=nil}
                        copied=""
                    }label:{Image(systemName:"chevron.left").frame(width:32,height:44)}
                    .accessibilityLabel(french ? "Retour":"Back")
                }
                Text(selecting ? (french ? "Destinataire":"Choose a lead"):(french ? "Modèles de courriel":"Email templates")).font(.title3.bold()).lineLimit(1).minimumScaleFactor(0.78)
                Spacer()
                Button(french ? "Fermer":"Done"){dismiss()}.font(.headline).frame(minHeight:44)
            }
            if !selecting {
                Picker("Language",selection:$french){
                    Text("English").tag(false)
                    Text("Français (Canada)").tag(true)
                }.pickerStyle(.segmented).onChange(of:french){value in
                    copied=""
                    UserDefaults.standard.set(value,forKey:"mailFrench")
                }
            }
        }.padding(.horizontal,18).padding(.vertical,10)
    }
    func searchBox(_ title:String,_ binding:Binding<String>)->some View{
        HStack{
            Image(systemName:"magnifyingglass").foregroundStyle(quiet)
            TextField(title,text:binding).autocorrectionDisabled()
            if !binding.wrappedValue.isEmpty {Button{binding.wrappedValue=""}label:{Image(systemName:"xmark.circle.fill")}}
        }.padding(13).background(panel,in:RoundedRectangle(cornerRadius:15))
    }
    var recipient:some View{
        HStack{
            Button{selecting=true}label:{
                HStack{
                    Image(systemName:"person.crop.circle.badge.plus").foregroundStyle(sea).font(.title2)
                    VStack(alignment:.leading,spacing:3){
                        Text(draft.company.isEmpty ? (french ? "Choisir un client potentiel":"Choose a lead"):draft.company).font(.subheadline.bold()).lineLimit(1)
                        Text(draft.address.isEmpty ? (french ? "Remplissage automatique":"Fill in contact details"):draft.address).font(.caption).foregroundStyle(quiet).lineLimit(1)
                    }
                    Spacer()
                    Image(systemName:"chevron.right").font(.caption).foregroundStyle(quiet)
                }.contentShape(Rectangle())
            }.buttonStyle(.plain)
            if !draft.id.isEmpty || !draft.email.isEmpty || !draft.company.isEmpty {
                Button{setLead(nil)}label:{Image(systemName:"xmark.circle.fill").frame(width:33,height:44)}.accessibilityLabel(french ? "Effacer":"Clear recipient")
            }
        }
    }
    var directory:some View {
        let q=leadQuery.trimmingCharacters(in:.whitespacesAndNewlines)
        let leads=d.rows.filter{x in
            !x.blocked && (q.isEmpty || [x.name,x["town"],x["email"],x["contact"]].contains{$0.localizedCaseInsensitiveContains(q)})
        }.sorted{$0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending}
        return VStack(spacing:12){
            searchBox(french ? "Nom, entreprise ou courriel":"Name, company or email",$leadQuery).padding(.horizontal,18)
            List{
                Button(french ? "Saisir les coordonnées":"Enter details manually"){setLead(nil)}.listRowBackground(panel)
                if leads.isEmpty {Text(french ? "Aucun résultat":"No matches").listRowBackground(ink)}
                ForEach(leads){x in
                    Button{setLead(x)}label:{
                        VStack(alignment:.leading,spacing:5){
                            Text(x.name).font(.headline)
                            Text([x["contact"],x["town"],x["email"]].filter{!$0.isEmpty}.joined(separator:" · ")).font(.caption).foregroundStyle(quiet)
                        }.frame(maxWidth:.infinity,alignment:.leading).padding(.vertical,6).contentShape(Rectangle())
                    }.buttonStyle(.plain).listRowBackground(ink)
                }
            }.listStyle(.plain).scrollContentBackground(.hidden).scrollDismissesKeyboard(.immediately)
        }
    }
    var list:some View{
        let q=query.trimmingCharacters(in:.whitespacesAndNewlines)
        let matches=library.templates.filter{x in
            q.isEmpty || [x.en.title,x.fr.title,x.en.subject,x.fr.subject,x.en.body,x.fr.body].contains{$0.localizedCaseInsensitiveContains(q)}
        }
        return ScrollView{
            LazyVStack(alignment:.leading,spacing:16){
                recipient.card()
                searchBox(french ? "Rechercher un modèle":"Search templates",$query)
                if matches.isEmpty { Text(french ? "Aucun modèle trouvé":"No matching templates").foregroundStyle(quiet) }
                ForEach(groups.indices,id:\.self){index in
                    let subset=matches.filter{$0.group==index}
                    if !subset.isEmpty {
                        Text(groups[index]).eyebrow().padding(.top,4)
                        VStack(spacing:0){
                            ForEach(subset){item in
                                Button{chosen=item;copied=""}label:{
                                    HStack{
                                        VStack(alignment:.leading,spacing:5){
                                            Text(item.letter(french).title).font(.headline)
                                            Text(item.letter(french).subject).font(.subheadline).foregroundStyle(quiet).lineLimit(2)
                                        }.multilineTextAlignment(.leading)
                                        Spacer()
                                        Image(systemName:"chevron.right").font(.caption.bold()).foregroundStyle(sea)
                                    }.padding(16).contentShape(Rectangle())
                                }.buttonStyle(.plain)
                                if item.id != subset.last?.id{Divider().padding(.leading,16)}
                            }
                        }.background(panel,in:RoundedRectangle(cornerRadius:19))
                    }
                }
            }.padding(18)
        }.scrollDismissesKeyboard(.immediately)
    }
    func copyButton(_ value:String,_ name:String,_ key:String)->some View{
        Button{copy(value,key)}label:{
            Label(copied==key ? (french ? "Copié":"Copied"):name,systemImage:copied==key ? "checkmark.circle.fill":"doc.on.doc")
                .font(.footnote.bold()).frame(minHeight:44)
        }
    }
    func compose(_ item:Outreach)->some View{
        let letter=item.letter(french)
        let subject=draft.subject(letter)
        let body=draft.body(letter,french:french,person:d.person)
        let link=draft.link(subject:subject,body:body)
        let unavailable=draft.unavailable(d.book)
        let all=(french ? "Objet : ":"Subject: ")+subject+"\n\n"+body
        return VStack(spacing:0){
            ScrollView{
                VStack(alignment:.leading,spacing:15){
                    Text(letter.title).font(.title2.bold())
                    VStack(alignment:.leading,spacing:11){
                        recipient
                        Divider()
                        TextField(french ? "Prénom (facultatif)":"First name (optional)",text:$draft.name).textContentType(.givenName).textInputAutocapitalization(.words)
                        Divider()
                        TextField(french ? "Entreprise (facultatif)":"Company (optional)",text:$draft.company).textContentType(.organizationName)
                        Divider()
                        TextField(french ? "Adresse courriel":"Recipient email",text:$draft.email).keyboardType(.emailAddress).textInputAutocapitalization(.never).autocorrectionDisabled()
                        Divider()
                        TextField(french ? "Mot personnalisé (facultatif)":"Personal opening (optional)",text:$draft.note,axis:.vertical).lineLimit(1...4)
                    }.card()
                    if unavailable {
                        Label(french ? "Fiche modifiée ou contact bloqué. Vérifiez la fiche et choisissez le destinataire à nouveau.":"Lead changed or contact is blocked. Review the lead and reselect the recipient.",systemImage:"hand.raised.fill").foregroundStyle(peach)
                    } else {
                        VStack(alignment:.leading,spacing:7){
                            HStack{Text(french ? "Objet":"Subject").eyebrow();Spacer();copyButton(subject,french ? "Copier":"Copy","subject")}
                            Text(subject).font(.headline).textSelection(.enabled)
                            Divider().padding(.top,8)
                            HStack{Text("Message").eyebrow();Spacer();copyButton(body,french ? "Copier":"Copy","message")}
                            Text(body).font(.body).lineSpacing(3).textSelection(.enabled)
                        }.card()
                        Text(french ? "Vérifiez le consentement, le destinataire et le compte d’envoi avant d’envoyer le courriel.":"Check consent, the recipient and your sending account before sending.").font(.footnote).foregroundStyle(quiet)
                    }
                }.padding(18)
            }.scrollDismissesKeyboard(.immediately)
            if !unavailable {
                Divider()
                if link==nil {Text(french ? "Ajoutez une adresse valide pour ouvrir un brouillon.":"Enter a valid email to open a draft.").font(.caption).foregroundStyle(quiet).padding(.top,7)}
                HStack(spacing:14){
                    copyButton(all,french ? "Tout copier":"Copy all","all")
                    Button{
                        if let link=link {openURL(link){ok in if !ok {failed=true}}}
                    }label:{Label(french ? "Réviser":"Review email",systemImage:"envelope").primaryButton()}
                    .disabled(link==nil).opacity(link==nil ? 0.5:1)
                }.padding(.horizontal,18).padding(.vertical,10)
            }
        }
    }
    var body:some View{
        VStack(spacing:0){
            top
            if selecting {directory} else if let item=chosen {compose(item)} else {list}
        }
        .background(ink.ignoresSafeArea()).tint(sea).preferredColorScheme(.dark)
        .overlay{if d.locked || scene != .active {Shield()}}
        .alert(french ? "Impossible d’ouvrir le courriel":"Mail app unavailable",isPresented:$failed){Button("OK"){}}
        message:{Text(french ? "Copiez l’objet et le message dans votre application de courriel.":"Copy the subject and message into your email app.")}
        .onAppear{
            guard !initialized else{return}
            initialized=true
            french=UserDefaults.standard.bool(forKey:"mailFrench")
            setLead(initial)
        }
        #if targetEnvironment(simulator)
        .task {
            guard ProcessInfo.processInfo.arguments.contains("--tour") else{return}
            french=false
            await readyForCapture("Templates")
            selecting=true
            await readyForCapture("Recipient")
            setLead(d.rows.first{$0.name=="Juniper Dental"})
            draft.name="Émilie"
            chosen=library.templates.first
            for isFrench in [false,true] {
                french=isFrench
                draft.note="R&D + Montréal"
                guard let letter=chosen?.letter(french) else {fatalError("Missing test template")}
                let text=draft.body(letter,french:french,person:d.person)
                let subject=draft.subject(letter)
                precondition(text.contains("Émilie") && text.contains(d.person) && subject.contains("Juniper Dental"))
                let url=draft.link(subject:subject,body:text)
                let items=url.flatMap{URLComponents(url:$0,resolvingAgainstBaseURL:false)?.queryItems}
                precondition(items?.count==2 && items?.last?.value==text.replacingOccurrences(of:"\n",with:"\r\n"))
                precondition(!Draft.valid("a@example.org\nBcc:b@example.org"))
                var blocked=d.book
                if var x=blocked.team[draft.id] {x["block"]="Yes";blocked.team[x.id]=x}
                precondition(draft.unavailable(blocked))
                copy(text,"message")
                precondition(UIPasteboard.general.string==text)
                draft.note=""
                await readyForCapture(isFrench ? "French":"English")
            }
        }
        #endif
    }
}

#if targetEnvironment(simulator)
@MainActor private func readyForCapture(_ name:String) async {
    let directory=FileManager.default.urls(for:.documentDirectory,in:.userDomainMask)[0]
    try? await Task.sleep(nanoseconds:2_000_000_000)
    guard !Task.isCancelled else{return}
    try! Data("Ready".utf8).write(to:directory.appendingPathComponent(name+".ready"))
    while !Task.isCancelled && !FileManager.default.fileExists(atPath:directory.appendingPathComponent(name+".done").path) {
        try? await Task.sleep(nanoseconds:200_000_000)
    }
}
#endif
