import CoreTransferable
import UniformTypeIdentifiers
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
    @Published var workClient=""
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

private let ink=Color(red:0.021,green:0.044,blue:0.048)
private let panel=Color(red:0.059,green:0.101,blue:0.104)
private let sea=Color(red:0.27,green:0.97,blue:0.61)
private let blue=Color(red:0.53,green:0.79,blue:0.96)
private let peach=Color(red:1,green:0.66,blue:0.43)
private let quiet=Color(red:0.66,green:0.74,blue:0.75)
private func hue(_ row:Lead) -> Color {[peach,blue,quiet,quiet][row.rank]}
private func dollars(_ value:Double)->String{value.formatted(.currency(code:"CAD").locale(Locale(identifier:"en_CA")).precision(.fractionLength(0...2)))}
private func total(_ list:[Lead],_ field:String)->Double { list.reduce(0){$0+(Double($1[field]) ?? 0)} }
private extension View {
    func card(_ fill:Color=panel) -> some View {
        padding(17).frame(maxWidth:.infinity,alignment:.leading).background(fill,in:RoundedRectangle(cornerRadius:19,style:.continuous)).overlay(RoundedRectangle(cornerRadius:19).stroke(Color.white.opacity(0.07),lineWidth:0.8))
    }
    func eyebrow()->some View{font(.system(.caption,design:.monospaced,weight:.semibold)).tracking(1.3).foregroundStyle(quiet).textCase(.uppercase)}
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
            .onChange(of:d.connected){if !$0 {d.edit=nil}}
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
                Brand(size:90)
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
                HStack{Brand(size:58);Text(Team.name).font(.title2.bold())}.foregroundStyle(sea)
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
            WorkDesk().tabItem{Label("Services",systemImage:"case.fill")}.tag(3)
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
    @State private var pipeline=false
    var body:some View {
        VStack(spacing:0) {
            Picker("Dashboard",selection:$pipeline){Text("Overview").tag(false);Text("Pipeline").tag(true)}.pickerStyle(.segmented).padding(.horizontal,19).padding(.vertical,6)
            if pipeline {Pipeline()} else {Overview()}
        }.background(ink)
    }
}
private struct Overview:View {
    @EnvironmentObject var d:Desk
    var won:[Lead]{d.rows.filter{$0["stage"]=="Won"}}
    var body:some View {
        Page(title:"Hi, \(d.person)"){
            VStack(alignment:.leading,spacing:16){
                HStack{
                    HStack(spacing:9){Brand();Text(Team.name).font(.headline.bold())}.foregroundStyle(sea)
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
            }.padding(21).background(LinearGradient(colors:[Color(red:0.035,green:0.24,blue:0.162),panel],startPoint:.topLeading,endPoint:.bottomTrailing),in:RoundedRectangle(cornerRadius:25))
            HStack(spacing:12){
                Button{d.show()}label:{Metric(value:"\(d.rows.count)",label:"Active leads",icon:"person.2.fill")}
                Button{d.show(level:"High")}label:{Metric(value:"\(d.rows.filter{$0.rank==0}.count)",label:"High priority",icon:"flag.fill",color:peach)}
            }
            WorkSummary()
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
                if !row.rev.isEmpty && !row.archived {
                    Section {
                        Button {
                            d.workClient=row.id
                            d.tab=3
                            d.edit=nil
                        } label: {
                            Label("View jobs & documents",systemImage:"case.fill")
                        }.disabled(row != (d.book.pending[row.id] ?? d.book.team[row.id]))
                        if row != (d.book.pending[row.id] ?? d.book.team[row.id]) {
                            Text("Save changes and reopen the client first.").font(.caption).foregroundStyle(quiet)
                        }
                    }.listRowBackground(panel)
                }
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
                Text(key=="jobs" ? "Service jobs":key.capitalized).eyebrow()
                Text("Phone · \(mine.summaryForConflict(key))")
                Text("Team · \(other.summaryForConflict(key))").foregroundStyle(quiet)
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
            HelpButton().card()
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
            Text("Version 4.1 · Native iPhone").font(.caption).foregroundStyle(quiet)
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
        if let x=book.records.first(where:{$0.name==names[0]}){book.team[x.id]=testWork(x)}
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
        .alert(french ? "Impossible d’ouvrir le courriel":"Mail app unavailable",isPresented:$failed){Button("OK"){}} message:{Text(french ? "Copiez l’objet et le message dans votre application de courriel.":"Copy the subject and message into your email app.")}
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

import PDFKit

private struct Service: Codable, Identifiable {
    var id:String
    var title:String
    var tasks:[String]
    static let catalog:[Service] = {
        if let url=Bundle.main.url(forResource:"Services",withExtension:"json"),
           let data=try? Data(contentsOf:url),let list=try? JSONDecoder().decode([Service].self,from:data), !list.isEmpty{return list}
        return [Service(id:"review",title:"Account review",tasks:["Confirm the request","Record decisions","Agree on next steps"]),
                Service(id:"support",title:"Client support",tasks:["Confirm scope","Record outcome"])]
    }()
}
private struct Job:Codable,Identifiable,Equatable {
    var id=UUID().uuidString
    var title=Service.catalog[0].title
    var tasks=Service.catalog[0].tasks
    var checked:[Int]=[]
    var state="Open"
    var owner=""
    var start:Date?
    var scope=""
    var findings=""
    var next=""
    var fee=""
    var tax=""
    var terms=""
    var sender:Sender?
    var issue:Date?
    var due:Date?
    var until:Date?
    var evidence:Date?
    var taxLabel:String?
    var billingAddress:String?
    var delivery:String?
    var invoiceDetail:String?
    var showTasks:Bool?
    var signatureSpace:Bool?
    var envelopeID:String?
    var envelopeState:String?
    var created=Date()
    var number:String {String(id.prefix(8)).uppercased()}
    var active:Bool {state != "Done" && state != "Cancelled"}
    var when:String {start?.formatted(date:.abbreviated,time:.shortened) ?? "Unscheduled"}
    var amount:Int? {
        guard let a=Self.cents(fee),let b=Self.cents(tax.isEmpty ? "0":tax) else{return nil}
        return a+b
    }
    static func cents(_ s:String)->Int? {
        let text=s.replacingOccurrences(of:",",with:".")
        guard text.range(of:"^[0-9]{1,8}([.][0-9]{1,2})?$",options:.regularExpression) != nil else{return nil}
        let parts=text.components(separatedBy:".")
        return (Int(parts[0]) ?? 0)*100+(Int(((parts.count>1 ? parts[1]:"")+"00").prefix(2)) ?? 0)
    }
    static func money(_ cents:Int)->String {String(format:"CAD %d.%02d",cents/100,cents%100)}
    var valid:Bool {!title.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty && ((fee.isEmpty && tax.isEmpty) || amount != nil)}
}
private extension Lead {
    var jobs:[Job]? {
        if self["jobs"].isEmpty {return []}
        return try? JSONDecoder().decode([Job].self,from:Data(self["jobs"].utf8))
    }
    func updating(_ work:Job,remove:Bool=false)throws -> Lead {
        guard var list=jobs else {throw Failure("Update the app to read this client’s work.")}
        list.removeAll{$0.id==work.id}
        if !remove {list.append(work)}
        var result=self
        let encoder=JSONEncoder()
        encoder.outputFormatting=[.sortedKeys,.withoutEscapingSlashes]
        result["jobs"]=String(decoding:try encoder.encode(list),as:UTF8.self)
        guard try encoder.encode(result).count<8100 else {throw Failure("This client’s shared record is nearly full. Export completed jobs to PDF and remove old jobs, or shorten the notes before saving.")}
        return result
    }
}
private struct Ticket:Identifiable {
    let client:Lead
    var job:Job
    var id:String {job.id}
    var isNew:Bool {!(client.jobs ?? []).contains{$0.id==job.id}}
    init(_ lead:Lead,_ job:Job?=nil,who:String=""){
        client=lead
        self.job=job ?? Job(owner:who.isEmpty ? lead["owner"]:who)
    }
}
private extension Desk {
    var tickets:[Ticket] {rows.flatMap{x in (x.jobs ?? []).map{Ticket(x,$0)}}.sorted{
        ($0.job.start ?? Date.distantFuture,$0.client.name) < ($1.job.start ?? Date.distantFuture,$1.client.name)
    }}
    var openWork:[Ticket] {tickets.filter{$0.job.active}}
}
private struct Brand:View {
    var size:CGFloat=38
    var body:some View {
        if let logo=UIImage(named:"Brand.png"){
            Image(uiImage:logo).resizable().scaledToFit().frame(width:size,height:size).clipShape(RoundedRectangle(cornerRadius:size*0.23))
        }else{Image(systemName:"shield.lefthalf.filled").font(.system(size:size*0.8)).foregroundStyle(sea)}
    }
}
private struct WorkSummary:View {
    @EnvironmentObject var d:Desk
    var body:some View {
        let jobs=d.openWork
        Button{d.tab=3}label:{
            HStack(spacing:14){
                Image(systemName:"case.fill").font(.title2).foregroundStyle(sea)
                VStack(alignment:.leading,spacing:5){
                    Text("\(jobs.count) open jobs").font(.headline)
                    if let first=jobs.first(where:{$0.job.start != nil}){
                        Text(first.client.name+" · "+first.job.when).lineLimit(2).font(.caption).foregroundStyle(quiet)
                    }else{Text("Schedule work or prepare a PDF").font(.caption).foregroundStyle(quiet)}
                }
                Spacer()
                Image(systemName:"arrow.up.right").foregroundStyle(sea)
            }.card()
        }
    }
}
private struct WorkDesk:View {
    @EnvironmentObject var d:Desk
    @Environment(\.scenePhase) var scene
    @State private var mode=0
    @State private var filter=""
    @State private var mine=false
    @State private var ticket:Ticket?
    @State private var forms=false
    @State private var queued:Ticket?
    @State private var history=false
    @State private var selectedClient=""
    private var selected:Lead? {d.rows.first{$0.id==selectedClient}}
    private func showClient(){
        guard !d.workClient.isEmpty else{return}
        selectedClient=d.workClient
        d.workClient=""
        mode=0;filter="";mine=false;history=false
    }
    var body:some View {
        ScrollView{
            VStack(alignment:.leading,spacing:17){
                HStack{
                    VStack(alignment:.leading,spacing:4){
                        Text("Services").font(.largeTitle.bold())
                        Text(d.summary).font(.caption).foregroundStyle(quiet)
                    }
                    Spacer()
                    Button{
                        if let client=selected,mode==0{ticket=Ticket(client,who:d.person)}
                        else{mode=1;filter="";mine=false}
                    }label:{Label("New job",systemImage:"plus").font(.subheadline.bold()).padding(12).foregroundStyle(ink).background(sea,in:Capsule())}
                }
                Button{forms=true}label:{
                    HStack(spacing:10){
                        Image(systemName:"signature").font(.title2)
                        Text("Forms & DocuSign").bold()
                        Spacer()
                        Image(systemName:"chevron.right").font(.caption.bold())
                    }.foregroundStyle(ink).padding(.horizontal,15).frame(height:49).background(sea,in:RoundedRectangle(cornerRadius:15))
                }
                Picker("Workspace",selection:$mode){
                    Text("Jobs").tag(0);Text("Clients").tag(1);Text("Tools").tag(2)
                }.pickerStyle(.segmented)
                if mode==2 {AssessMenu();FieldTools()}
                else {
                    if let client=selected,mode==0 {
                        Button{selectedClient=""}label:{
                            HStack{Text(client.name).bold();Spacer();Image(systemName:"xmark.circle.fill")}.foregroundStyle(sea).card()
                        }.accessibilityLabel("Clear client filter for "+client.name)
                    }
                    HStack{
                        Image(systemName:"magnifyingglass").foregroundStyle(quiet)
                        TextField("Client, town or service",text:$filter)
                        if !filter.isEmpty{Button{filter=""}label:{Image(systemName:"xmark.circle.fill")}}
                    }.padding(13).background(panel,in:RoundedRectangle(cornerRadius:14))
                    HStack{
                        Button{mine.toggle()}label:{Label("Mine",systemImage:mine ? "checkmark.circle.fill":"circle").foregroundStyle(mine ? sea:quiet)}
                        Spacer()
                        if mode==0 {Button{history.toggle()}label:{Text(history ? "Show open":"Show closed").foregroundStyle(sea)}}
                        else {Button{d.add()}label:{Label("Add client",systemImage:"person.badge.plus").foregroundStyle(sea)}}
                    }.font(.subheadline.weight(.medium))
                    if mode==0 {jobs}else{clients}
                }
            }.padding(19)
        }.background(ink).refreshable{await d.sync()}.buttonStyle(.plain)
        .onAppear{showClient()}
        .onChange(of:d.workClient){_ in showClient()}
        .onChange(of:mode){if $0==1{selectedClient=""}}
        .sheet(isPresented:$forms,onDismiss:{
            if let next=queued{ticket=next;queued=nil}
        }){
            StationeryMenu(sender:Sender(d.person),choose:{queued=$0}).environmentObject(d).tint(sea).preferredColorScheme(.dark)
                .overlay{if d.locked || !d.connected || scene == .background {Shield().environmentObject(d)}}
        }
        .sheet(item:$ticket){t in
            JobEditor(ticket:t,job:t.job).environmentObject(d).preferredColorScheme(.dark).tint(sea)
                .overlay{if d.locked || !d.connected || scene == .background {Shield().environmentObject(d)}}
        }
        #if targetEnvironment(simulator)
        .task {
            if ProcessInfo.processInfo.arguments.contains("--review"){mode=2;return}
            guard ProcessInfo.processInfo.arguments.contains("--work") else{return}
            await readyForCapture("Jobs")
            mode=2
            await readyForCapture("Tools")
            mode=0
            ticket=d.openWork.first
        }
        #endif
    }
    private func matches(_ x:Lead)->Bool {
        filter.isEmpty || [x.name,x["town"],x["territory"],x["service"]].contains{$0.localizedCaseInsensitiveContains(filter)}
    }
    private var clients:some View {
        let list=d.rows.filter{x in
            if mine && x["owner"] != d.person {return false}
            return matches(x) || (x.jobs ?? []).contains{j in j.title.localizedCaseInsensitiveContains(filter)}
        }.sorted{a,b in
            if (a["stage"]=="Won") != (b["stage"]=="Won") {return a["stage"]=="Won"}
            return a.name.localizedCaseInsensitiveCompare(b.name) == .orderedAscending
        }
        return LazyVStack(alignment:.leading,spacing:10){
            Text("Select a client to start a job").eyebrow()
            if list.isEmpty{Text("No matches. Try another name.").foregroundStyle(quiet)}
            ForEach(list){x in
                Button{ticket=Ticket(x,who:d.person)}label:{
                    HStack{
                        VStack(alignment:.leading,spacing:5){
                            Text(x.name).font(.headline)
                            Text([x["town"],x.blocked ? "Do not contact":x["stage"],"\(x.jobs?.count ?? 0) jobs"].filter{!$0.isEmpty}.joined(separator:" · ")).font(.caption).foregroundStyle(quiet)
                        }
                        Spacer()
                        Image(systemName:"plus.circle").foregroundStyle(sea).font(.title2)
                    }.card()
                }.disabled(x.jobs==nil)
            }
        }
    }
    private var jobs:some View {
        let only=selected?.id
        let list=d.tickets.filter{t in
            if let id=only,id != t.client.id{return false}
            return t.job.active != history && (!mine || t.job.owner==d.person) && (matches(t.client) || t.job.title.localizedCaseInsensitiveContains(filter))
        }
        return LazyVStack(alignment:.leading,spacing:13){
            Text("\(history ? "Closed":"Open") jobs  /  \(list.count)").eyebrow()
            if d.rows.contains(where:{$0.jobs==nil}) {Text("Some jobs need a newer app version.").foregroundStyle(peach)}
            if list.isEmpty {
                VStack(alignment:.leading,spacing:14){
                    Image(systemName:"calendar.badge.plus").font(.largeTitle).foregroundStyle(sea)
                    Text("No jobs in this view").font(.title3.bold())
                    Text("Choose a client to schedule an appointment, prepare a proposal or start a review.").foregroundStyle(quiet)
                    if let client=selected {
                        Button{ticket=Ticket(client,who:d.person)}label:{Text("New job").primaryButton()}
                    }else{
                        Button{mode=1;filter=""}label:{Text("Choose client").primaryButton()}
                    }
                }.card()
            }
            ForEach(list){t in
                let j=t.job
                Button{ticket=t}label:{
                    VStack(alignment:.leading,spacing:12){
                        HStack{
                            Text(j.state.uppercased()).font(.caption2.bold()).tracking(1.1).foregroundStyle(j.state=="Waiting" ? peach:sea)
                            Spacer()
                            Text(j.owner).font(.caption.bold()).foregroundStyle(quiet)
                        }
                        Text(t.client.name).font(.title3.bold())
                        Text(j.title).font(.subheadline).foregroundStyle(quiet)
                        ProgressView(value:Double(j.checked.count),total:Double(max(1,j.tasks.count))).tint(sea)
                        HStack{
                            Label(j.when,systemImage:"clock").foregroundStyle(j.active && (j.start ?? Date.distantFuture)<Date() ? peach:quiet)
                            Spacer()
                            Text("\(j.checked.count)/\(j.tasks.count)").foregroundStyle(quiet)
                            Image(systemName:"chevron.right").foregroundStyle(sea)
                        }.font(.caption.weight(.medium))
                    }.card()
                }
            }
        }
    }
}

private struct JobEditor:View {
    @EnvironmentObject var d:Desk
    @Environment(\.dismiss) var dismiss
    let ticket:Ticket
    @State var job:Job
    @State private var remove=false
    @State private var doc="Report"
    @State private var export=false
    @State private var review=false
    @State private var direct=false
    private var sender:Binding<Sender>{Binding(get:{job.sender ?? Sender(d.person)},set:{job.sender=$0})}
    private var prepared:Job{
        var value=job
        value.sender=sender.wrappedValue
        if direct {value.signatureSpace=true}
        return value
    }
    private func optionalText(_ key:WritableKeyPath<Job,String?>)->Binding<String>{
        Binding(get:{job[keyPath:key] ?? ""},set:{job[keyPath:key]=$0})
    }
    @ViewBuilder private func chooseDate(_ name:String,_ key:WritableKeyPath<Job,Date?>)->some View{
        Toggle(name,isOn:Binding(get:{job[keyPath:key] != nil},set:{job[keyPath:key]=$0 ? Date():nil}))
        if job[keyPath:key] != nil{DatePicker(name,selection:Binding(get:{job[keyPath:key] ?? Date()},set:{job[keyPath:key]=$0}),displayedComponents:.date)}
    }
    private var suggestedCheck:CheckKind {
        let title=job.title.lowercased()
        if title.contains("insurance"){return .readiness}
        if title.contains("microsoft"){return .microsoft}
        if title.contains("google"){return .google}
        return .email
    }
    @State private var failure=""
    @State private var chosen=""
    @State private var reset=false
    @State private var confirmCancel=false
    private var client:Lead {ticket.client}
    private var current:Lead? {d.book.pending[client.id] ?? d.book.team[client.id]}
    private var shared:Bool {current?.rev==client.rev && d.connected && !d.locked}
    private var canExport:Bool {shared && sender.wrappedValue.valid && job.valid && !client.blocked && (doc=="Report" || job.amount != nil)}
    func commit(_ deleting:Bool=false){
        guard shared else {failure="This record changed. Copy new notes and reopen the job to review the latest version.";return}
        if !deleting && !sender.wrappedValue.valid{failure="Review the sender name and email.";return}
        if !deleting && job.sender==nil {job.sender=Sender(d.person)}
        do{
            let changed=try client.updating(job,remove:deleting)
            if d.save(changed){dismiss()}
            else{failure=d.errorMessage ?? "Save failed";d.errorMessage=nil}
        }catch{failure=error.localizedDescription}
    }
    private func applyService(){
        guard let s=Service.catalog.first(where:{$0.id==chosen}) else{return}
        job.title=s.title;job.tasks=s.tasks;job.checked=[]
    }
    private var exportPanel:some View{
        Section{
            Picker("Document",selection:$doc){ForEach(["Report","Proposal","Invoice"],id:\.self){Text($0).tag($0)}}.pickerStyle(.segmented)
            SenderFields(person:sender)
            if client.blocked{Text("Sharing disabled for this contact.").foregroundStyle(peach)}
            else if !shared{Text("Reopen this client to review the latest changes.").foregroundStyle(peach)}
            else if doc != "Report" && job.amount==nil{Text("Enter the service fee under Billing first.").foregroundStyle(peach)}
            HStack(spacing:14){
                Button{direct=false;export=true}label:{Label("Preview",systemImage:"doc.richtext").frame(maxWidth:.infinity)}.buttonStyle(.bordered)
                Button{direct=true;export=true}label:{Label("DocuSign",systemImage:"signature").frame(maxWidth:.infinity)}.buttonStyle(.borderedProminent).foregroundStyle(ink)
            }.disabled(!canExport)
            DisclosureGroup("Document details"){
                TextField("Client address (optional)",text:optionalText(\.billingAddress),axis:.vertical)
                chooseDate("Set issue date",\.issue)
                if doc=="Report"{
                    chooseDate("Evidence date",\.evidence)
                    Toggle("Include work checklist",isOn:Binding(get:{job.showTasks ?? false},set:{job.showTasks=$0}))
                }else if doc=="Invoice"{
                    chooseDate("Payment due",\.due)
                    TextField("Service date or reference",text:optionalText(\.invoiceDetail),axis:.vertical)
                }else{
                    chooseDate("Valid through",\.until)
                    TextField("Deliverables and timing",text:optionalText(\.delivery),axis:.vertical)
                }
                if doc != "Proposal"{
                    Toggle("Receipt signature area",isOn:Binding(get:{job.signatureSpace ?? false},set:{job.signatureSpace=$0}))
                }
                Text("From applies to this job’s documents. The assigned teammate stays the same. Review dates and amounts before sending.").font(.caption).foregroundStyle(quiet)
            }
        }header:{Text("Documents · From")}footer:{Text("Tap Save to keep your changes. DocuSign opens a PDF handoff.")}
        .listRowBackground(panel)
    }
    private var overview:some View {
        Section{
            VStack(alignment:.leading,spacing:7){
                Text(client.name).font(.title2.bold())
                Text("JOB  /  "+job.number).font(.caption.monospaced()).foregroundStyle(sea)
            }.padding(.vertical,4)
            Menu{
                ForEach(Service.catalog){s in
                    Button(s.title){chosen=s.id;if job.checked.isEmpty{applyService()}else{reset=true}}
                }
            }label:{Label("Choose service checklist",systemImage:"list.bullet.rectangle").foregroundStyle(sea)}
            .confirmationDialog("Replace the checklist and clear its progress?",isPresented:$reset,titleVisibility:.visible){
                Button("Replace checklist"){applyService()}
            }
            TextField("Service name",text:$job.title,axis:.vertical).font(.headline)
            Picker("Assigned to",selection:$job.owner){ForEach(Team.owners,id:\.self){Text($0).tag($0)}}
            Picker("Status",selection:$job.state){ForEach(["Open","In progress","Waiting","Done","Cancelled"],id:\.self){Text($0).tag($0)}}
            Toggle("Appointment",isOn:Binding(get:{job.start != nil},set:{job.start=$0 ? Date():nil}))
            if job.start != nil {
                DatePicker("Local time",selection:Binding(get:{job.start ?? Date()},set:{job.start=$0}))
                Text(TimeZone.current.identifier).font(.caption).foregroundStyle(quiet)
            }
        }.listRowBackground(panel)
    }
    @ViewBuilder private var progress:some View {
        Section{
            Button{review=true}label:{
                HStack{
                    Image(systemName:"shield.lefthalf.filled").foregroundStyle(sea)
                    VStack(alignment:.leading,spacing:4){
                        Text("Security Tools").font(.headline).foregroundStyle(sea)
                        Text("Import a report or review insurance evidence").font(.caption).foregroundStyle(quiet)
                    }
                    Spacer();Image(systemName:"chevron.right")
                }.padding(.vertical,4)
            }
        }.listRowBackground(panel)
        Section{
            ForEach(job.tasks.indices,id:\.self){i in
                let done=job.checked.contains(i)
                Button{
                    if done {job.checked.removeAll{$0==i}}else{job.checked.append(i)}
                }label:{
                    HStack(alignment:.top,spacing:12){
                        Image(systemName:done ? "checkmark.circle.fill":"circle").foregroundStyle(done ? sea:quiet)
                        Text(job.tasks[i]).foregroundStyle(done ? quiet:Color.white)
                    }.padding(.vertical,3)
                }
            }
        }header:{Text("Checklist · \(job.checked.count) of \(job.tasks.count)")}
        .listRowBackground(panel)
        Section{
            TextField("Agreed scope",text:$job.scope,axis:.vertical).lineLimit(2...8)
            TextField("Findings and work completed",text:$job.findings,axis:.vertical).lineLimit(2...8)
            TextField("Next steps and owner",text:$job.next,axis:.vertical).lineLimit(2...8)
        }header:{Text("Client report")}footer:{Text("These notes sync with your team. Leave out passwords, keys and private incident evidence.")}
        .listRowBackground(panel)
    }
    @ViewBuilder private var documents:some View {
        Section{
            HStack{Text("Service fee");Spacer();TextField("CAD",text:$job.fee).keyboardType(.decimalPad).multilineTextAlignment(.trailing)}
            HStack{Text("Tax amount");Spacer();TextField("CAD",text:$job.tax).keyboardType(.decimalPad).multilineTextAlignment(.trailing)}
            if let amount=job.amount {Text("Total  ·  "+Job.money(amount)).font(.headline.monospacedDigit()).foregroundStyle(sea)}
            else if !job.fee.isEmpty || !job.tax.isEmpty {Text("Enter a fee and optional tax amount with up to two decimals.").foregroundStyle(peach)}
            TextField("Tax label or registration (optional)",text:optionalText(\.taxLabel))
            TextField("Payment terms and instructions",text:$job.terms,axis:.vertical).lineLimit(2...5)
        }header:{Text("Billing · CAD")}footer:{Text("Tax is entered as a dollar amount. Billing does not change the sales pipeline.")}
        .listRowBackground(panel)
        Section{
            TextField("Envelope ID (optional)",text:Binding(get:{job.envelopeID ?? ""},set:{job.envelopeID=String($0.prefix(64))}))
                .textInputAutocapitalization(.never).autocorrectionDisabled()
            Picker("Status",selection:Binding(get:{job.envelopeState ?? "Untracked"},set:{job.envelopeState=$0})){
                ForEach(["Untracked","Draft","Sent","Completed","Declined","Voided"],id:\.self){Text($0).tag($0)}
            }
        }header:{Text("DocuSign · manual tracking")}footer:{Text("Verify the status in DocuSign. Save to share this note with your team. Never paste a signing link.")}
        .listRowBackground(panel)
    }
    var body:some View {
        NavigationStack{
            Form{
                exportPanel
                overview
                progress
                documents
                if !ticket.isNew {
                    Button("Remove job",role:.destructive){remove=true}.listRowBackground(panel)
                        .confirmationDialog("Delete this job for both teammates?",isPresented:$remove,titleVisibility:.visible){
                            Button("Delete job",role:.destructive){commit(true)}
                        }
                }
            }.scrollContentBackground(.hidden).background(ink).scrollDismissesKeyboard(.interactively)
            .navigationDestination(isPresented:$export){DocumentDesk(client:client,job:prepared,kind:doc,forSigning:direct)}
            .navigationDestination(isPresented:$review){
                AssessScreen(kind:suggestedCheck,attach:{summary in
                    if !job.findings.contains(summary){job.findings += (job.findings.isEmpty ? "":"\n\n")+summary}
                })
            }
            .navigationTitle(ticket.isNew ? "New job":"Job details").navigationBarTitleDisplayMode(.inline)
            .toolbar{
                ToolbarItem(placement:.cancellationAction){Button("Cancel"){if job==ticket.job{dismiss()}else{confirmCancel=true}}}
                ToolbarItem(placement:.confirmationAction){Button("Save"){commit()}.disabled(!job.valid)}
            }
            .confirmationDialog("Discard unsaved changes?",isPresented:$confirmCancel,titleVisibility:.visible){
                Button("Discard changes",role:.destructive){dismiss()}
            }
            .alert("Couldn’t save",isPresented:Binding(get:{!failure.isEmpty},set:{if !$0{failure=""}})){Button("OK"){failure=""}}message:{Text(failure)}
            #if targetEnvironment(simulator)
            .task {
                guard ProcessInfo.processInfo.arguments.contains("--work"), !export else{return}
                await readyForCapture("Job")
                export=true
            }
            #endif
        }.interactiveDismissDisabled()
    }
}

private struct Autograph:View {
    @Binding var strokes:[[CGPoint]]
    @State private var drawing=false
    var body:some View {
        Canvas{ctx,size in
            for stroke in strokes {
                var p=Path()
                p.addLines(stroke.map{CGPoint(x:$0.x*size.width,y:$0.y*size.height)})
                ctx.stroke(p,with:.color(.black),style:StrokeStyle(lineWidth:2.5,lineCap:.round,lineJoin:.round))
            }
        }.frame(height:106).frame(maxWidth:.infinity).background(Color.white).clipShape(RoundedRectangle(cornerRadius:12)).contentShape(Rectangle())
        .overlay{
            GeometryReader{geo in
                Color.clear.contentShape(Rectangle()).gesture(DragGesture(minimumDistance:0).onChanged{v in
                    if !drawing {strokes.append([]);drawing=true}
                    guard !strokes.isEmpty else{return}
                    strokes[strokes.count-1].append(CGPoint(x:min(1,max(0,v.location.x/max(1,geo.size.width))),y:min(1,max(0,v.location.y/max(1,geo.size.height)))))
                }.onEnded{_ in drawing=false})
            }
        }.accessibilityLabel("Draw signature")
    }
}
private struct PDFPreview:UIViewRepresentable {
    let bytes:Data
    func makeUIView(context:Context)->PDFView {
        let view=PDFView()
        view.displayMode = .singlePageContinuous
        view.autoScales=true
        view.document=PDFDocument(data:bytes)
        return view
    }
    func updateUIView(_ view:PDFView,context:Context){}
}
private struct PDFItem:Transferable {
    let bytes:Data
    let name:String
    static var transferRepresentation:some TransferRepresentation {
        DataRepresentation(exportedContentType:.pdf){item in item.bytes}
    }
}
private struct ExportPDF:FileDocument {
    static var readableContentTypes:[UTType]{[.pdf]}
    var data:Data
    init(_ data:Data){self.data=data}
    init(configuration:ReadConfiguration)throws{guard let bytes=configuration.file.regularFileContents else{throw Failure("Missing PDF.")};data=bytes}
    func fileWrapper(configuration:WriteConfiguration)throws->FileWrapper{FileWrapper(regularFileWithContents:data)}
}
private struct Handoff:View {
    var data:Data
    var name:String
    var client:Lead?
    @State private var saving=false
    @State private var saved=false
    @State private var error=false
    var body:some View {
        ScrollView{
            VStack(alignment:.leading,spacing:20){
                Label("DocuSign",systemImage:"signature").font(.largeTitle.bold()).foregroundStyle(sea)
                Text("Save the reviewed PDF, then attach it in DocuSign. No document or recipient is sent automatically.").foregroundStyle(quiet)
                VStack(alignment:.leading,spacing:14){
                    Text("1   Export PDF").font(.headline)
                    Text(name+".pdf").font(.callout.monospaced()).foregroundStyle(quiet)
                    Button{saving=true}label:{Label(saved ? "Save another copy":"Save to Files",systemImage:"square.and.arrow.down").primaryButton()}
                    if saved{Label("Saved to Files",systemImage:"checkmark.circle.fill").foregroundStyle(sea)}
                }.card()
                VStack(alignment:.leading,spacing:12){
                    Text("2   Confirm the signer").font(.headline)
                    if let client=client{
                    Text(client.name).bold()
                    if !client["contact"].isEmpty{Text(client["contact"])}
                    if Draft.valid(client["email"]) {Text(client["email"]).textSelection(.enabled).foregroundStyle(sea)}
                    }
                    Text("Verify the signer and their email before sending.").font(.footnote).foregroundStyle(quiet)
                }.card()
                VStack(alignment:.leading,spacing:14){
                    Text("3   Request signatures").font(.headline)
                    Text("In DocuSign, create an envelope, attach the saved PDF, add recipients and position the signing fields. Review before sending. Record the envelope ID in the job.").foregroundStyle(quiet)
                    if let url=URL(string:"https://apps.docusign.com/send"){
                        Link(destination:url){Label("Open DocuSign",systemImage:"arrow.up.right.square").primaryButton()}
                    }
                }.card()
            }.padding(18)
        }.background(ink).navigationBarTitleDisplayMode(.inline)
        .fileExporter(isPresented:$saving,document:ExportPDF(data),contentType:.pdf,defaultFilename:name){result in
            switch result{case .success:saved=true;case .failure:error=true}
        }
        .alert("The PDF wasn’t saved",isPresented:$error){Button("OK"){error=false}}
        #if targetEnvironment(simulator)
        .task {
            if ProcessInfo.processInfo.arguments.contains("--work"){
                precondition(PDFDocument(data:data) != nil)
                await readyForCapture("Handoff")
            }
        }
        #endif
    }
}
private struct DocumentDesk:View {
    @EnvironmentObject var d:Desk
    let client:Lead
    let job:Job
    let kind:String
    let forSigning:Bool
    @State private var strokes:[[CGPoint]]=[]
    @State private var signer=""
    @State private var signing=false
    @State private var bytes=Data()
    @State private var signed=false
    @State private var stamp=Date()
    @State private var renderingID=UUID()
    @State private var handoff=false
    private var allowed:Bool {
        let live=d.book.pending[client.id] ?? d.book.team[client.id]
        return live?.rev==client.rev && live?.blocked==false && d.connected && !d.locked
    }
    private func render(_ includeSignature:Bool){
        signed=includeSignature
        bytes=JobPDF(client:client,job:job,kind:kind,stamp:stamp,signer:includeSignature ? signer:"",strokes:includeSignature ? strokes:[]).render()
        renderingID=UUID()
        signing=false
    }
    var body:some View{
        VStack(spacing:14){
            if !allowed {Text("Sharing paused. Check your connection and reopen the client.").padding()}
            else if signing {
                ScrollView{
                    VStack(alignment:.leading,spacing:16){
                        Text(client.name).font(.title2.bold())
                        Text(acknowledgement(kind)).font(.headline)
                        TextField("Signer’s name and title",text:$signer).textFieldStyle(.roundedBorder).textContentType(.name)
                        Autograph(strokes:$strokes)
                        Button("Clear signature"){strokes=[]}
                        Text("The signature is included only in this PDF. Save a copy before leaving the preview.").font(.footnote).foregroundStyle(quiet)
                        Button{stamp=Date();render(true)}label:{Text("Apply signature").primaryButton()}
                            .disabled(signer.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty || signer.count>80 || !strokes.contains{$0.count>3})
                        Button("Back to preview"){signing=false}
                    }.padding()
                }
            }else if !bytes.isEmpty{
                PDFPreview(bytes:bytes).id(renderingID)
                if signed {Text("Save the signed copy now. It won’t be kept in the CRM.").font(.caption).foregroundStyle(peach)}
                HStack(spacing:14){
                    Button{if signed{strokes=[];signer="";render(false)}else{signing=true}}label:{
                        Label(signed ? "Remove":"Sign",systemImage:signed ? "trash":"signature")
                    }.buttonStyle(.bordered)
                    ShareLink(item:PDFItem(bytes:bytes,name:kind+"-"+job.number+".pdf"),preview:SharePreview(kind+" · "+job.number)){
                        Label("Save or share",systemImage:"square.and.arrow.up").font(.subheadline.bold())
                    }.buttonStyle(.borderedProminent).foregroundStyle(ink)
                }
                Button{handoff=true}label:{Label("Continue to DocuSign",systemImage:"signature").primaryButton()}.padding(.horizontal,18).padding(.bottom,8)
            }
        }.frame(maxWidth:.infinity,maxHeight:.infinity).background(ink)
        .navigationTitle(forSigning ? "DocuSign · Review PDF":kind+" · "+job.number).navigationBarTitleDisplayMode(.inline)
        .navigationDestination(isPresented:$handoff){
            if allowed {Handoff(data:bytes,name:kind+"-"+job.number,client:client)}
            else{Text("Reopen the client to verify sharing permission.")}
        }
        .onAppear{if bytes.isEmpty{render(false)}}
        #if targetEnvironment(simulator)
        .task {
            if ProcessInfo.processInfo.arguments.contains("--work"){
                precondition(PDFDocument(data:bytes)?.pageCount ?? 0 > 0)
                await readyForCapture("Document")
                handoff=true
            }
        }
        #endif
    }
}

private enum LocalReview {
    static func coverage(_ total:String,_ enabled:String)->String? {
        guard total.count<=8,enabled.count<=8,let count=Int(total),let using=Int(enabled),
              count>0,using>=0,using<=count else{return nil}
        let pct=String(format:"%.2f",100*Double(using)/Double(count))
        return "MFA coverage  ·  \(pct)%\n\(using) of \(count) active accounts with MFA enabled.\n\(count-using) without MFA enabled.\nBased on client-supplied totals. Enforcement was not verified."
    }
    static func email(_ input:String)->String? {
        guard input.utf8.count<=8192 else{return nil}
        let flat=input.trimmingCharacters(in:.whitespacesAndNewlines).lowercased()
            .replacingOccurrences(of:"\\r?\\n[\\t ]+",with:" ",options:.regularExpression)
        guard flat.hasPrefix("authentication-results:"), !flat.contains("\n"),!flat.contains("\r") else{return nil}
        var text="",depth=0,quoted=false,escape=false
        for c in flat {
            if escape{escape=false;continue}
            if c=="\\" && (quoted || depth>0){escape=true;continue}
            if c=="\"" && depth==0{quoted.toggle();continue}
            if quoted{continue}
            if c=="("{depth+=1;continue}
            if c==")"{depth-=1;if depth<0{return nil};continue}
            if depth==0{text.append(c)}
        }
        guard depth==0,!quoted,!escape else{return nil}
        let parts=text.components(separatedBy:";")
        guard parts.count>=2,let first=parts.first,!first.dropFirst("authentication-results:".count).trimmingCharacters(in:.whitespaces).isEmpty else{return nil}
        let names=["spf","dkim","dmarc"]
        let results=["pass","fail","none","neutral","softfail","temperror","permerror","policy"]
        var seen=[String:[String]]()
        for part in parts.dropFirst(){
            let fields=part.split(separator:"=",maxSplits:1)
            guard fields.count==2,let status=fields[1].split(whereSeparator:{$0.isWhitespace}).first else{continue}
            let method=String(fields[0]).trimmingCharacters(in:.whitespaces)
            if names.contains(method) && results.contains(String(status)){seen[method,default:[]].append(String(status))}
        }
        guard !seen.isEmpty else{return nil}
        return "Reported by the supplied header\n"+names.map{$0.uppercased()+"  ·  "+(seen[$0]?.joined(separator:", ") ?? "not reported")}.joined(separator:"\n")
    }
    static func backup(_ last:Date,_ target:Int,now:Date=Date())->String {
        let hours=now.timeIntervalSince(last)/3600
        if hours<0{return "Check the backup timestamp."}
        let age=String(format:"%.1f hours",hours)
        return "Backup age  ·  "+age+"\nTarget  ·  \(target) hours\n"+(hours>Double(target) ? "Outside the agreed interval. Contact the backup owner.":"Within the agreed interval.")+"\nRestore not verified."
    }
    static func plan(_ start:Date)->String {
        let items=[(0,"Record the request, impact and decision maker."),(4,"Confirm the response owner and next client update."),(24,"Review operational impact and outstanding decisions."),(48,"Review recovery status and outstanding client needs."),(72,"Record decisions, remaining work and next review.")]
        return items.map{h,s in start.addingTimeInterval(Double(h)*3600).formatted(date:.abbreviated,time:.shortened)+"  ·  "+TimeZone.current.identifier+"\n"+s}.joined(separator:"\n\n")
    }
}
private struct FieldTools:View {
    @State private var tool=0
    @State private var header=""
    @State private var result=""
    @State private var invalid=false
    @State private var backup=Date().addingTimeInterval(-86400)
    @State private var target=24
    @State private var incident=Date()
    @State private var total=""
    @State private var enabled=""
    var body:some View {
        VStack(alignment:.leading,spacing:15){
            Label("Runs on this iPhone",systemImage:"iphone").eyebrow()
            Picker("Tool",selection:$tool){Text("Email").tag(0);Text("Backup").tag(1);Text("Incident").tag(2);Text("MFA").tag(3)}.pickerStyle(.segmented)
            if tool==0 {email}
            else if tool==3 {accounts}
            else if tool==1 {
                Text("Backup timing").font(.title2.bold())
                Text("Use the last successful backup time from the client’s records.").foregroundStyle(quiet)
                DatePicker("Last success",selection:$backup,in:...Date()).datePickerStyle(.compact)
                Stepper("Target · \(target) hours",value:$target,in:1...720)
                Button{result=LocalReview.backup(backup,target)}label:{Text("Check timing").primaryButton()}
            }else{
                Text("72-hour response plan").font(.title2.bold())
                Text("Set internal check-ins with the client. Adjust the schedule for each situation.").foregroundStyle(quiet)
                DatePicker("Start",selection:$incident)
                Button{result=LocalReview.plan(incident)}label:{Text("Build timeline").primaryButton()}
            }
            if !result.isEmpty {
                Divider()
                Text(result).font(.subheadline).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
                Button{
                    UIPasteboard.general.setItems([["public.utf8-plain-text":result]],options:[.localOnly:true,.expirationDate:Date().addingTimeInterval(300)])
                }label:{Label("Copy summary for job notes",systemImage:"doc.on.doc").foregroundStyle(sea)}
            }
        }.card()
        .onChange(of:tool){_ in result="";header="";invalid=false}
        .onChange(of:backup){_ in result=""}.onChange(of:target){_ in result=""}.onChange(of:incident){_ in result=""}
        .onDisappear{header="";result="";invalid=false}
    }
    private var accounts:some View {
        Group{
            Text("MFA coverage").font(.title2.bold())
            Text("Use totals from the same Microsoft 365 or Google Workspace report. No sign-in or account names needed.").foregroundStyle(quiet)
            TextField("Active accounts",text:$total).keyboardType(.numberPad).textFieldStyle(.roundedBorder)
                .onChange(of:total){_ in result="";invalid=false}
            TextField("Accounts with MFA enabled",text:$enabled).keyboardType(.numberPad).textFieldStyle(.roundedBorder)
                .onChange(of:enabled){_ in result="";invalid=false}
            Button{
                let report=LocalReview.coverage(total,enabled)
                invalid=report==nil;result=report ?? ""
            }label:{Text("Calculate coverage").primaryButton()}
            if invalid{Text("Use whole numbers. Enabled accounts cannot exceed the active total.").foregroundStyle(peach)}
        }
    }
    private var email:some View {
        Group {
            Text("Email authentication").font(.title2.bold())
            Text("Paste one Authentication-Results header from a trusted receiving mail service. Leave out the message body.").foregroundStyle(quiet)
            TextField("Authentication-Results: …",text:$header,axis:.vertical).lineLimit(3...6).font(.callout.monospaced())
                .autocorrectionDisabled().textInputAutocapitalization(.never).padding(12).background(ink,in:RoundedRectangle(cornerRadius:12))
                .onChange(of:header){_ in invalid=false;result=""}
            Button{
                let summary=LocalReview.email(header)
                invalid=summary==nil;result=summary ?? ""
            }label:{Text("Read reported results").primaryButton()}
            if invalid {Text("Paste a single header with an SPF, DKIM or DMARC result, up to 8 KB.").foregroundStyle(peach)}
            Text("A header can be forged. This does not verify the sender or prove a message is safe. The raw header is never added to your CRM.").font(.footnote).foregroundStyle(quiet)
            if !header.isEmpty {Button("Clear header"){header=""}.foregroundStyle(sea)}
        }
    }
}
#if targetEnvironment(simulator)
private func testWork(_ client:Lead)->Lead {
    testEvidence()
    var job=Job(owner:Team.owners[0])
    job.start=Date().addingTimeInterval(5400)
    job.state="In progress";job.checked=[0];job.scope="Review the team’s access process."
    job.fee="123.45";job.tax="7,12"
    precondition(job.amount==13057 && Job.cents("1.005")==nil && Job.cents("-5")==nil)
    let updated=try! client.updating(job)
    precondition(updated.jobs==[job])
    let removed=try! updated.updating(job,remove:true)
    precondition(removed.jobs==[])
    precondition(LocalReview.email("Authentication-Results: mx.example; spf=fail (dkim=pass); dmarc=fail")?.contains("DKIM  ·  not reported")==true)
    precondition(LocalReview.email("Authentication-Results: mx.example; spf=fail\nFrom: example")==nil)
    precondition(LocalReview.backup(Date().addingTimeInterval(-36000),1).contains("Outside"))
    precondition(LocalReview.plan(Date()).contains("recovery"))
    precondition(LocalReview.coverage("40","35")?.contains("87.50%")==true)
    precondition(LocalReview.coverage("0","0")==nil && LocalReview.coverage("1","2")==nil)
    job.findings="2SV enrolled · 21 of 24 rows (87.5%)\nReported no · 3   /   Unknown · 0"
    job.next="Confirm open items with the account administrator."
    job.delivery="A written summary and one review call."
    job.terms="Payment is due within 15 days of invoicing."
    job.due=Date().addingTimeInterval(15*86400)
    job.until=job.due
    job.evidence=Date()
    job.sender=Sender(Team.owners[1])
    let signedJob=try! client.updating(job)
    precondition(signedJob.jobs?.first?.sender?.key==Team.owners[1] && signedJob.jobs?.first?.owner==job.owner)
    for kind in ["Report","Invoice","Proposal"]{
        let proof=JobPDF(client:client,job:job,kind:kind,stamp:Date(),signer:"",strokes:[]).render()
        let pdf=PDFDocument(data:proof)!
        precondition(pdf.pageCount>0 && pdf.string?.contains(Team.owners[1])==true)
        let url=FileManager.default.urls(for:.documentDirectory,in:.userDomainMask)[0].appendingPathComponent(kind+".pdf")
        try! proof.write(to:url)
    }
    job.findings=String(repeating:"Test document line. \n",count:100)
    for kind in ["Report","Invoice","Proposal"]{
        let data=JobPDF(client:client,job:job,kind:kind,stamp:Date(),signer:"Example",strokes:[[.zero,CGPoint(x:1,y:1)]]).render()
        let doc=PDFDocument(data:data)!
        precondition(doc.pageCount >= (kind=="Report" ? 2:1))
        precondition(doc.string?.contains("Example")==true)
        if kind != "Report"{precondition(doc.string?.contains("130.57")==true)}
    }
    return signedJob
}
#endif

import zlib
private enum CheckKind:Int, CaseIterable, Identifiable {
    case email, microsoft, google, readiness
    var id:Int {rawValue}
    var name:String {["Email Shield","Microsoft 365","Google Workspace","Insurance readiness"][rawValue]}
    var icon:String {["envelope.fill","person.badge.key.fill","person.2.fill","checklist"][rawValue]}
    var detail:String {["DMARC aggregate report","MFA registration","Two-step verification","Evidence & next steps"][rawValue]}
    var help:String {[
        "Open one DMARC aggregate XML report or a gzip file (.xml.gz). Unpack ZIP archives in Files first. Results describe the supplied message counts only.",
        "Use the Microsoft user registration details CSV. Include one row per account and a column named isMfaRegistered or MFA registered. Registration does not confirm enforcement.",
        "Use one row per account with is_2sv_enrolled and, if available, is_2sv_enforced. English 2-Step Verification column names are accepted. Enrollment and enforcement are counted separately.",
        "Mark the evidence you reviewed. Use the insurer’s own questions for final responses. This checklist measures documentation progress only."
    ][rawValue]}
}
private struct Assessment {
    let title:String
    let lines:[String]
    var summary:String {([title+"  ·  "+Team.stamp()]+lines).joined(separator:"\n")}
}
private enum Evidence {
    static let fields=["Multi-factor authentication","Backup and restore records","Device protection","Update process","Access reviews","Incident response plan","Staff training","Vendor oversight"]
    static let states=["Unreviewed","Documented","Missing","Not applicable"]
    static func calculate(_ choices:[Int])->Assessment {
        let total=choices.filter{$0 != 3}.count
        let done=choices.filter{$0==1}.count
        var lines=[total==0 ? "No applicable items selected.":"\(done) of \(total) applicable items documented."]
        for (i,name) in states.enumerated(){
            let list=fields.indices.filter{choices[$0]==i}.map{fields[$0]}
            if !list.isEmpty {lines.append(name+": "+list.joined(separator:", ")+".")}
        }
        lines.append("Documentation review only. Confirm requirements with the insurer.")
        return Assessment(title:CheckKind.readiness.name,lines:lines)
    }
    static func load(_ url:URL,for kind:CheckKind)throws->Assessment {
        let access=url.startAccessingSecurityScopedResource()
        defer{if access{url.stopAccessingSecurityScopedResource()}}
        let file=try FileHandle(forReadingFrom:url)
        defer{try? file.close()}
        guard let data=try file.read(upToCount:4_194_305),data.count<=4_194_304,!data.isEmpty else{throw Failure("Choose a nonempty file up to 4 MB.")}
        return try review(data,for:kind)
    }
    static func review(_ data:Data,for kind:CheckKind)throws->Assessment {
        let raw=data.starts(with:[0x1f,0x8b]) ? try expand(data):data
        guard let str=String(data:raw,encoding:.utf8),!str.contains("\0") else{throw Failure("Use UTF-8 CSV or XML. Extract ZIP files in Files first.")}
        let input=str.hasPrefix("\u{feff}") ? String(str.dropFirst()):str
        if kind == .email {return try Aggregate().decode(input)}
        guard kind == .microsoft || kind == .google else{throw Failure("Select a report type.")}
        return try accountReport(input,for:kind)
    }
    static func expand(_ data:Data)throws->Data {
        var stream=z_stream()
        let error=Failure("Use a valid gzip file with one report under 8 MB uncompressed.")
        guard inflateInit2_(&stream,31,ZLIB_VERSION,Int32(MemoryLayout<z_stream>.size))==Z_OK else{throw error}
        defer{inflateEnd(&stream)}
        let capacity=8_388_608
        var output=Data(count:capacity)
        let status:Int32=data.withUnsafeBytes{(input:UnsafeRawBufferPointer) in
            output.withUnsafeMutableBytes{(dest:UnsafeMutableRawBufferPointer) in
                stream.next_in=UnsafeMutablePointer(mutating:input.bindMemory(to:UInt8.self).baseAddress)
                stream.avail_in=UInt32(data.count)
                stream.next_out=dest.bindMemory(to:UInt8.self).baseAddress
                stream.avail_out=UInt32(capacity)
                return inflate(&stream,Z_FINISH)
            }
        }
        guard status==Z_STREAM_END,stream.avail_in==0 else{throw error}
        return output.prefix(Int(stream.total_out))
    }
    static func normalized(_ text:String)->String {text.lowercased().filter{$0.isLetter || $0.isNumber}}
    static func flag(_ text:String)->Bool? {
        switch normalized(text){
        case "yes","true","enabled","registered","enrolled","on","1","enforced":return true
        case "no","false","disabled","notregistered","notenrolled","off","0","notenforced":return false
        default:return nil
        }
    }
    static func accountReport(_ text:String,for kind:CheckKind)throws->Assessment {
        let rowsText=text.replacingOccurrences(of:"\r\n",with:"\n").replacingOccurrences(of:"\r",with:"\n")
        let first=rowsText.prefix(while:{$0 != "\n"})
        let separator:Character=first.contains("\t") ? "\t":(first.contains(",") ? ",":";")
        var headings=[String](),columns=[String](),cell="",quoted=false,closed=false
        var key=0,enforcement:Int?,account:Int?,seen=Set<String>()
        var total=0,yes=0,unknown=0,forced=0,unsure=0
        let malformed=Failure("Check the CSV header, quotes and row lengths. Use one row per account.")
        func finish()throws{
            columns.append(cell);cell="";closed=false
            defer{columns=[]}
            if columns.allSatisfy({$0.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty}) {return}
            if headings.isEmpty {
                headings=columns.map(normalized)
                let options=kind == .microsoft ? ["ismfaregistered","mfaregistered","multifactorauthenticationregistered"]:["is2svenrolled","accountsis2svenrolled","2stepverificationenrolled","2svenrolled","2stepverificationenrollment","2stepverificationenrollmentstatus"]
                let hits=headings.indices.filter{options.contains(headings[$0])}
                guard hits.count==1 else{throw Failure("Missing or ambiguous "+(kind == .microsoft ? "isMfaRegistered":"is_2sv_enrolled")+" column. Check the selected service.")}
                key=hits[0]
                account=headings.firstIndex(where:{["userprincipalname","email","emailaddress","primaryemail","useremail"].contains($0)})
                if kind == .google {enforcement=headings.firstIndex(where:{["is2svenforced","accountsis2svenforced","2stepverificationenforced","2svenforced","2stepverificationenforcement","2stepverificationenforcementstatus"].contains($0)})}
                return
            }
            guard columns.count==headings.count,total<100000 else{throw malformed}
            if let index=account{
                let id=columns[index].trimmingCharacters(in:.whitespaces).lowercased()
                guard !id.isEmpty,seen.insert(id).inserted else{throw Failure("Empty or duplicate account ID. Use one row per account.")}
            }
            total+=1
            if let registered=flag(columns[key]) {if registered {yes+=1}} else{unknown+=1}
            if let i=enforcement {
                if let value=flag(columns[i]) {if value {forced+=1}}else{unsure+=1}
            }
        }
        for c in rowsText {
            if columns.count>500 || cell.utf8.count>100000 {throw malformed}
            if quoted {
                if c=="\"" {quoted=false;closed=true}else{cell.append(c)}
            }else if c==separator {columns.append(cell);cell="";closed=false}
            else if c=="\n"{try finish()}
            else if c=="\"" && (cell.isEmpty || closed) {
                if closed {cell.append("\"")};closed=false;quoted=true
            }else if closed || c=="\"" {throw malformed}
            else{cell.append(c)}
        }
        guard !quoted else{throw malformed}
        try finish()
        guard total>0,unknown<total else{throw Failure("No recognized account statuses. Use Yes/No or True/False.")}
        let label=kind == .microsoft ? "MFA registered":"2SV enrolled"
        let pct=String(format:"%.1f",100.0*Double(yes)/Double(total))
        var lines=["\(label) · \(yes) of \(total) rows (\(pct)%)","Reported no · \(total-yes-unknown)   /   Unknown · \(unknown)"]
        if enforcement != nil {lines.append("2SV enforced · \(forced)   /   No · \(total-forced-unsure)   /   Unknown · \(unsure)")}
        else {lines.append("Enforcement was not assessed.")}
        lines.append("Based on the supplied CSV. Confirm the account list and review date with the administrator.")
        return Assessment(title:kind.name,lines:lines)
    }
}
private final class Aggregate:NSObject,XMLParserDelegate {
    private var path=[String](),value="",domain="",values=[String:String]()
    private var count=0,passed=0,quarantine=0,rejected=0
    private var invalid=false
    private var root=false
    private let bad=Failure("Use a DMARC aggregate report with policy domain, positive counts and pass/fail policy results.")
    func decode(_ xml:String)throws->Assessment {
        guard !xml.contains("<!DOCTYPE"),!xml.contains("<!ENTITY") else{throw bad}
        let parser=XMLParser(data:Data(xml.utf8))
        parser.delegate=self
        parser.shouldProcessNamespaces=true
        parser.shouldResolveExternalEntities=false
        parser.externalEntityResolvingPolicy = .never
        guard parser.parse(),!invalid,root,count>0,!domain.isEmpty,domain.utf8.count<=253,
              domain.range(of:"^[a-z0-9.-]+$",options:.regularExpression) != nil else{throw bad}
        return Assessment(title:"Email Shield · "+domain,lines:[
            "DMARC aligned · \(passed) of \(count) messages",
            "Neither method aligned · \(count-passed)",
            "Reported disposition · \(quarantine) quarantine, \(rejected) reject, \(count-quarantine-rejected) none.",
            "One supplied aggregate report. Confirm the period and legitimate senders with the email administrator."
        ])
    }
    func parser(_ parser:XMLParser,didStartElement elementName:String,namespaceURI:String?,qualifiedName:String?,attributes:[String:String]=[:]){
        if path.isEmpty{root=elementName=="feedback"}
        if path.count>20 || elementName.utf8.count>100{invalid=true;parser.abortParsing();return}
        path.append(elementName);value=""
        if path==["feedback","record"]{values=[:]}
    }
    func parser(_ parser:XMLParser,foundCharacters string:String){
        if value.utf8.count+string.utf8.count>65536{invalid=true;parser.abortParsing()}else{value+=string}
    }
    func parser(_ parser:XMLParser,foundCDATA data:Data){self.parser(parser,foundCharacters:String(decoding:data,as:UTF8.self))}
    func parser(_ parser:XMLParser,didEndElement name:String,namespaceURI:String?,qualifiedName:String?){
        guard !path.isEmpty else{invalid=true;return}
        defer{path.removeLast();value=""}
        let result=value.trimmingCharacters(in:.whitespacesAndNewlines).lowercased()
        let key=path.joined(separator:"/")
        if key=="feedback/policy_published/domain" {if !domain.isEmpty{invalid=true};domain=result}
        if key=="feedback/record/row/count" || (key=="feedback/record/row/policy_evaluated/"+name && ["dkim","spf","disposition"].contains(name)){
            if values[name] != nil {invalid=true}
            values[name]=result
        }
        if key=="feedback/record" {
            guard let n=Int(values["count"] ?? ""),n>0,n<=1_000_000_000,let d=values["dkim"],let s=values["spf"],let action=values["disposition"],
                  ["pass","fail"].contains(d),["pass","fail"].contains(s),["quarantine","none","reject"].contains(action) else{invalid=true;return}
            count+=n
            if d=="pass" || s=="pass"{passed+=n}
            if action=="quarantine"{quarantine+=n}
            if action=="reject"{rejected+=n}
        }
    }
}

private struct AssessScreen:View {
    @Environment(\.dismiss) private var dismiss
    @State var kind:CheckKind
    let attach:((String)->Void)?
    @State private var choices=Array(repeating:0,count:Evidence.fields.count)
    @State private var report:Assessment?
    @State private var importing=false
    @State private var busy=false
    @State private var message=""
    @State private var confirm=false
    @State private var copied=false
    private var result:Assessment? {
        if kind == .readiness && choices.contains(where:{$0 != 0}){return Evidence.calculate(choices)}
        return report
    }
    private func load(_ url:URL){
        let selected=kind
        busy=true;report=nil;copied=false
        Task {
            defer{busy=false}
            do{
                let summary=try await Task.detached(priority:.userInitiated){try Evidence.load(url,for:selected)}.value
                report=summary
            }catch{message=(error as? Failure)?.errorDescription ?? "Could not read that file. Download it to Files first and try again."}
        }
    }
    var body:some View {
        ScrollView{
            VStack(alignment:.leading,spacing:16){
                if attach != nil {
                    Menu{
                        ForEach(CheckKind.allCases){choice in
                            Button(choice.name){kind=choice;report=nil;copied=false}
                        }
                    }label:{HStack{Text(kind.name).font(.title2.bold());Spacer();Image(systemName:"chevron.up.chevron.down")}.foregroundStyle(sea)}
                    .disabled(busy)
                }else{Text(kind.name).font(.title.bold())}
                VStack(alignment:.leading,spacing:15){
                    Label(kind.detail,systemImage:kind.icon).font(.headline)
                    Text(kind.help).font(.subheadline).foregroundStyle(quiet)
                    if kind != .readiness {
                        Button{importing=true}label:{
                            if busy {ProgressView().frame(maxWidth:.infinity)}
                            else{Label(kind == .email ? "Open DMARC report":"Open account CSV",systemImage:"folder").primaryButton()}
                        }.disabled(busy)
                        Label("On-device analysis · 4 MB maximum",systemImage:"lock.fill").font(.caption).foregroundStyle(quiet)
                    }else{
                        ForEach(Evidence.fields.indices,id:\.self){i in
                            Divider()
                            VStack(alignment:.leading,spacing:6){
                                Text(Evidence.fields[i]).font(.subheadline.bold())
                                Picker(Evidence.fields[i],selection:$choices[i]){
                                    ForEach(Evidence.states.indices,id:\.self){n in Text(Evidence.states[n]).tag(n)}
                                }.labelsHidden().pickerStyle(.menu).tint(choices[i]==2 ? peach:sea)
                            }
                        }
                    }
                }.card()
                if let output=result {summary(output)}
                if kind != .readiness {
                    Text("Original files and account names stay out of the CRM. Check the reporting period and client before saving a summary.").font(.footnote).foregroundStyle(quiet)
                }
            }.padding(19)
        }.background(ink).buttonStyle(.plain)
        .navigationTitle("Security Tools").navigationBarTitleDisplayMode(.inline)
        .fileImporter(isPresented:$importing,allowedContentTypes:[.data],allowsMultipleSelection:false){response in
            do {if let file=try response.get().first {load(file)}}
            catch{message="The file could not be opened."}
        }
        .alert("Import unavailable",isPresented:Binding(get:{!message.isEmpty},set:{if !$0{message=""}})){
            Button("OK"){message=""}
        }message:{Text(message)}
        .confirmationDialog("Add this summary to the job’s client-facing findings?",isPresented:$confirm,titleVisibility:.visible){
            Button("Add to findings"){if let output=result{attach?(output.summary);dismiss()}}
        }message:{Text("Review the findings and tap Save in the job editor to sync.")}
        #if targetEnvironment(simulator)
        .task {
            guard ProcessInfo.processInfo.arguments.contains("--review") else{return}
            report=try! Evidence.accountReport("isMfaRegistered\ntrue\ntrue\nfalse\ntrue",for:.microsoft)
            await readyForCapture("Assessment")
        }
        #endif
    }
    private func summary(_ output:Assessment)->some View {
        VStack(alignment:.leading,spacing:13){
            Text("Review summary").eyebrow()
            Text(output.title).font(.headline).foregroundStyle(sea)
            ForEach(output.lines,id:\.self){line in Text(line).font(.subheadline).fixedSize(horizontal:false,vertical:true)}
            if attach != nil {
                Button{confirm=true}label:{Label("Add to job",systemImage:"plus.circle.fill").primaryButton()}
            }else{
                Button{
                    UIPasteboard.general.setItems([["public.utf8-plain-text":output.summary]],options:[.localOnly:true,.expirationDate:Date().addingTimeInterval(300)])
                    copied=true
                }label:{Label(copied ? "Copied":"Copy summary",systemImage:"doc.on.doc").foregroundStyle(sea)}
                Text("To add results directly, open a client job and choose Security Tools.").font(.caption).foregroundStyle(quiet)
            }
        }.card().onChange(of:output.summary){_ in copied=false}
    }
}
private struct AssessMenu:View {
    @EnvironmentObject var d:Desk
    @Environment(\.scenePhase) var scene
    @State private var selected:CheckKind?
    var body:some View {
        VStack(alignment:.leading,spacing:14){
            HStack{Text("Security Tools").font(.title2.bold());Spacer();Image(systemName:"shield.lefthalf.filled").foregroundStyle(sea)}
            ForEach(CheckKind.allCases){k in
                Button{selected=k}label:{
                    HStack(spacing:12){
                        Image(systemName:k.icon).font(.title3).frame(width:29).foregroundStyle(sea)
                        VStack(alignment:.leading,spacing:4){
                            Text(k.name).font(.headline)
                            Text(k.detail).font(.caption).foregroundStyle(quiet)
                        }
                        Spacer();Image(systemName:"chevron.right").foregroundStyle(quiet)
                    }.frame(minHeight:46).contentShape(Rectangle())
                }
                if k != .readiness{Divider()}
            }
        }.card()
        .sheet(item:$selected){k in
            NavigationStack{
                AssessScreen(kind:k,attach:nil)
                    .toolbar{ToolbarItem(placement:.confirmationAction){Button("Done"){selected=nil}}}
            }.tint(sea).preferredColorScheme(.dark)
            .overlay{if d.locked || !d.connected || scene == .background{Shield().environmentObject(d)}}
        }
        #if targetEnvironment(simulator)
        .task {
            if ProcessInfo.processInfo.arguments.contains("--review"){selected = .microsoft}
        }
        #endif
    }
}
#if targetEnvironment(simulator)
private func testEvidence(){
    let ms="User Principal Name,MFA registered,Display Name\r\none,Yes,\"Sample, User\"\r\ntwo,No,Second\r\nthree,,Third"
    let sample=try! Evidence.review(Data(ms.utf8),for:.microsoft)
    precondition(sample.summary.contains("1 of 3") && sample.summary.contains("Unknown · 1") && !sample.summary.contains("Sample"))
    let google="email,is_2sv_enrolled,is_2sv_enforced\na,true,false\nb,true,true"
    let g=try! Evidence.accountReport(google,for:.google)
    precondition(g.summary.contains("2 of 2") && g.summary.contains("enforced · 1"))
    precondition((try? Evidence.accountReport(google,for:.microsoft))==nil)
    precondition((try? Evidence.accountReport(google+"\nb,true,false",for:.google))==nil)
    let zipped=Data(base64Encoded:"H4sIAAAAAAACCsss9k1LDEpNzywuSS1KTeHlKikqTeXlSkvMKU4FANcdUEAcAAAA")!
    let unzipped=try! Evidence.review(zipped,for:.microsoft)
    precondition(unzipped.summary.contains("1 of 2"))
    let item="<record><row><count>12</count><policy_evaluated><dkim>pass</dkim><spf>fail</spf><disposition>none</disposition></policy_evaluated></row></record>"
    let xml="<feedback><policy_published><domain>example.org</domain></policy_published>"+item+item.replacingOccurrences(of:"pass",with:"fail").replacingOccurrences(of:"12",with:"2").replacingOccurrences(of:"none",with:"quarantine")+"</feedback>"
    let verdict=try! Evidence.review(Data(xml.utf8),for:.email)
    precondition(verdict.summary.contains("12 of 14") && verdict.summary.contains("2 quarantine"))
    precondition((try? Aggregate().decode("<!DOCTYPE feedback>"+xml))==nil)
    precondition((try? Aggregate().decode(xml.replacingOccurrences(of:"12",with:"0")))==nil)
    precondition(Evidence.calculate([1,1,3,2,0,0,0,0]).summary.contains("2 of 7"))
}
#endif

private struct JobPDF {
    let client:Lead
    let job:Job
    let kind:String
    let stamp:Date
    let signer:String
    let strokes:[[CGPoint]]
    var from:Sender {job.sender ?? Sender(job.owner)}
    var reference:String {
        let code=kind=="Report" ? "RPT":(kind=="Invoice" ? "INV":"PRO")
        return code+"-"+job.number
    }
    func render()->Data {
        let format=UIGraphicsPDFRendererFormat()
        format.documentInfo=[kCGPDFContextTitle as String:kind+" "+reference,kCGPDFContextAuthor as String:Stationery.current.company]
        let page=CGRect(x:0,y:0,width:612,height:792)
        return UIGraphicsPDFRenderer(bounds:page,format:format).pdfData{ctx in
            let sheet=Paper(ctx,self)
            sheet.compose()
        }
    }
}
private final class Paper {
    let ctx:UIGraphicsPDFRendererContext
    let doc:JobPDF
    let info=Stationery.current
    let black=UIColor(white:0.11,alpha:1)
    let gray=UIColor(white:0.26,alpha:1)
    let green=UIColor(red:0.18,green:0.62,blue:0.357,alpha:1)
    let forest=UIColor(red:0.03,green:0.47,blue:0.26,alpha:1)
    let mint=UIColor(red:0.91,green:0.966,blue:0.934,alpha:1)
    let soft=UIColor(red:0.953,green:0.965,blue:0.960,alpha:1)
    var y:CGFloat=0
    var page=0
    var sectionIndex=0
    var j:Job{doc.job}
    var person:Sender{doc.from}
    var bill:Bool{doc.kind=="Invoice"}
    var report:Bool{doc.kind=="Report"}
    init(_ context:UIGraphicsPDFRendererContext,_ source:JobPDF){ctx=context;doc=source}
    func font(_ size:CGFloat,_ weight:Int)->UIFont{
        let name=["Regular","Medium","SemiBold","Bold","ExtraBold"][weight]
        return UIFont(name:"Inter-"+name,size:size) ?? UIFont.systemFont(ofSize:size,weight:[UIFont.Weight.regular,.medium,.semibold,.bold,.heavy][weight])
    }
    func box(_ x:CGFloat,_ top:CGFloat,_ w:CGFloat,_ h:CGFloat,_ color:UIColor,_ radius:CGFloat=0){
        color.setFill()
        UIBezierPath(roundedRect:CGRect(x:x,y:top,width:w,height:h),cornerRadius:radius).fill()
    }
    func line(_ top:CGFloat,_ x:CGFloat=44,_ end:CGFloat=568){box(x,top,end-x,0.7,UIColor(white:0.88,alpha:1))}
    func txt(_ value:String,_ x:CGFloat,_ baseline:CGFloat,_ limit:CGFloat,_ size:CGFloat=10,_ weight:Int=0,_ color:UIColor?=nil,_ right:Bool=false,_ tracking:CGFloat=0){
        let s=value.components(separatedBy:.newlines).joined(separator:" ") as NSString
        let face=font(size,weight)
        let attr:[NSAttributedString.Key:Any]=[.font:face,.foregroundColor:color ?? black,.kern:tracking]
        let width=s.size(withAttributes:attr).width
        let ratio=min(1,limit/max(width,1))
        let g=ctx.cgContext
        g.saveGState()
        g.translateBy(x:x+(right ? limit-width*ratio:0),y:baseline)
        g.scaleBy(x:ratio,y:ratio)
        s.draw(at:CGPoint(x:0,y:-face.ascender),withAttributes:attr)
        g.restoreGState()
    }
    func cap(_ title:String,_ x:CGFloat,_ top:CGFloat,_ w:CGFloat){
        txt(title.uppercased(),x,top,w,7.8,3,forest,false,1.1)
    }
    func formatted(_ date:Date)->String {
        let f=DateFormatter();f.locale=Locale(identifier:"en_CA");f.dateFormat="dd MMM yyyy"
        return f.string(from:date)
    }
    func nextPage(){
        ctx.beginPage();page+=1
        box(0,0,612,6,green)
        if let img=UIImage(named:"Letterhead.png"){img.draw(in:CGRect(x:40,y:22,width:79.32,height:56))}
        else{txt(info.company,44,54,120,15,4,forest)}
        txt(report ? "CLIENT REPORT":(bill ? "BILLING STATEMENT":"PROFESSIONAL SERVICES"),186,38,382,8,2,green,true,1.6)
        txt(report ? "Security Review Report":(bill ? "Invoice":"Service Proposal"),150,60,418,20,4,black,true)
        txt(info.web+"   ·   "+person.contact,135,76,433,8.6,1,gray,true)
        line(92)
        box(44,671,524,45,soft,5);box(44,671,4,45,green,2)
        cap("Your contact",60,689,93)
        txt(person.label+"   ·   "+person.contact,159,689,397,9,2)
        txt(info.mailing,159,704,397,8.6,0,gray)
        txt(doc.reference+"     /     "+doc.client.name,44,737,420,8.2,1,gray)
        txt("Page \(page)",485,737,83,8.2,2,gray,true)
        box(0,755.5,612,2.5,green);box(0,758,612,34,black)
        txt(info.company,44,772,315,8.4,3,.white)
        txt(info.web,373,772,195,8.4,3,UIColor(red:0.36,green:0.79,blue:0.54,alpha:1),true)
        txt(info.business,44,782.5,352,7.2,0,.lightGray)
        txt(info.languages,397,782.5,171,7.2,0,.lightGray,true)
        y=118
        if page==1{
            txt(doc.client.name,44,117,376,14,3)
            let clientLine=[doc.client["contact"],j.billingAddress ?? "",doc.client["town"]].filter{!$0.isEmpty}.joined(separator:"   ·   ")
            txt(clientLine,44,135,367,9.5,0,gray)
            txt(doc.reference,423,116,145,11,3,forest,true)
            txt("Issued "+formatted(j.issue ?? doc.stamp),407,134,161,9.2,1,gray,true)
            box(44,151,524,49,soft,5)
            cap("Service",56,169,230);txt(j.title,56,186,231,9.4,2)
            cap("Prepared by",302,169,100);txt(person.name,302,186,100,9.4,2)
            let date=report ? j.evidence:(bill ? j.due:j.until)
            if let date=date{
                cap(report ? "Evidence date":(bill ? "Payment due":"Valid through"),414,169,143)
                txt(formatted(date),414,186,143,9.4,2)
            }else{
                cap("Reference",414,169,143);txt(j.number,414,186,143,9.4,2)
            }
            y=229
        }
    }
    func room(_ h:CGFloat){if y+h>658{nextPage()}}
    func heading(_ title:String,_ reserve:CGFloat=65){
        room(reserve);sectionIndex+=1
        box(44,y-10,18,18,green,9)
        txt(String(sectionIndex),50,y+2.5,10,9.5,3,.white)
        txt(title,69,y+3,499,11.5,3)
        line(y+12);y+=33
    }
    func paragraph(_ value:String){
        let value=value.trimmingCharacters(in:.whitespacesAndNewlines)
        if value.isEmpty{return}
        let store=NSTextStorage(string:value,attributes:[.font:font(10,0),.foregroundColor:gray])
        let layout=NSLayoutManager()
        let area=NSTextContainer(size:CGSize(width:524,height:CGFloat.greatestFiniteMagnitude))
        area.lineFragmentPadding=0
        layout.addTextContainer(area);store.addLayoutManager(layout)
        let range=layout.glyphRange(for:area)
        layout.enumerateLineFragments(forGlyphRange:range){rect,_,_,glyphs,_ in
            self.room(max(6,rect.height-7))
            layout.drawGlyphs(forGlyphRange:glyphs,at:CGPoint(x:44,y:self.y-10-rect.minY))
            self.y+=max(15,rect.height+2)
        }
        y+=14
    }
    func block(_ title:String,_ content:String){
        if content.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty{return}
        heading(title);paragraph(content);y+=8
    }
    func money(_ cents:Int)->String{
        let f=NumberFormatter();f.locale=Locale(identifier:"en_CA");f.numberStyle = .decimal;f.minimumFractionDigits=2;f.maximumFractionDigits=2
        return "$"+(f.string(from: NSNumber(value:Double(cents)/100)) ?? String(cents))
    }
    func fees(){
        guard let sum=j.amount,let fee=Job.cents(j.fee) else{return}
        if !bill{
            heading("Fees and payment",100)
            let label=(j.taxLabel ?? "").isEmpty ? "Tax":(j.taxLabel ?? "Tax")
            paragraph("Professional fee "+money(fee)+"    /    "+label+" "+money(sum-fee))
            paragraph(j.terms)
            room(43)
            box(44,y-6,524,40,mint,5)
            txt("Proposed total",58,y+20,245,11,3,forest)
            txt("CAD "+money(sum),310,y+21,244,14,3,forest,true)
            y+=58
            return
        }
        heading(bill ? "Services provided":"Professional fees",186)
        box(44,y-7,524,27,soft,3);cap("Description",56,y+10,299);cap("Qty",384,y+10,35);cap("Amount (CAD)",467,y+10,93)
        y+=42
        txt(j.title,56,y,311,10,1);txt("1",391,y,27,10,1)
        txt(money(fee),430,y,125,10,2,black,true)
        line(y+11);y+=32
        let tax=(j.taxLabel ?? "").trimmingCharacters(in:.whitespaces)
        txt(tax.isEmpty ? "Tax":tax,60,y,350,9.5,1,gray,true)
        txt(money(sum-fee),429,y,126,9.5,2,black,true)
        y+=15
        box(44,y,524,41,mint,5);txt(bill ? "Amount due":"Proposed total",58,y+26,245,11,3,forest)
        txt("CAD "+money(sum),310,y+27,244,14,3,forest,true);y+=69
    }
    func findings(){
        guard !j.findings.isEmpty else{return}
        let pattern=#"(2SV enrolled|MFA registered) · ([0-9]+) of ([0-9]+) rows [^\n]*\nReported no · ([0-9]+)   /   Unknown · ([0-9]+)"#
        let src=j.findings as NSString
        if let re=try? NSRegularExpression(pattern:pattern),
           let hit=re.firstMatch(in:j.findings,range:NSRange(location:0,length:src.length)),
           let yes=Int(src.substring(with:hit.range(at:2))),let count=Int(src.substring(with:hit.range(at:3))),
           let no=Int(src.substring(with:hit.range(at:4))),let unknown=Int(src.substring(with:hit.range(at:5))),
           count>0,count<=100000,unknown==0,yes<=count,no==count-yes {
            heading("Findings",145)
            let isGoogle=src.substring(with:hit.range(at:1)).hasPrefix("2SV")
            box(44,y-7,524,79,mint,6)
            for (a,h,n) in [(58,"Accounts reviewed",count),(240,isGoogle ? "Enrolled":"Registered",yes),(409,isGoogle ? "Not enrolled":"Not registered",no)]{
                cap(h,CGFloat(a),y+12,148);txt(String(n),CGFloat(a),y+36,148,18,3)
            }
            box(58,y+49,496,7,UIColor(white:0.84,alpha:1),3)
            if yes>0{box(58,y+49,496*CGFloat(yes)/CGFloat(count),7,green,3)}
            y+=97
            paragraph(j.findings)
            y+=8
        }else{block("Findings",j.findings)}
    }
    func approval(){
        room(124)
        heading(bill ? "Receipt of invoice":(report ? "Receipt of report":"Client acceptance"),124)
        let top=y-8
        box(44,top,524,94,mint,6)
        txt(acknowledgement(doc.kind),57,top+20,496,9.2,1)
        if !doc.strokes.isEmpty{
            black.setStroke()
            for points in doc.strokes{
                let p=UIBezierPath();p.lineWidth=1.15;p.lineCapStyle = .round
                for (i,v) in points.enumerated(){
                    let q=CGPoint(x:60+v.x*187,y:top+25+v.y*40)
                    if i==0{p.move(to:q)}else{p.addLine(to:q)}
                }
                p.stroke()
            }
            txt(doc.signer,273,top+62,171,10,2)
            txt(formatted(doc.stamp),463,top+62,90,9.4,1)
        }
        for (x,end,label) in [(57,257,"Authorized signature"),(273,447,"Printed name and title"),(463,554,"Date")]{
            box(CGFloat(x),top+70,CGFloat(end-x),0.6,gray)
            txt(label,CGFloat(x),top+83,CGFloat(end-x),8,1,gray)
        }
        y+=113
    }
    func compose(){
        nextPage()
        if report{
            block("Scope and evidence",j.scope)
            findings()
            block("Next steps",j.next)
            if j.showTasks==true || [j.scope,j.findings,j.next].allSatisfy({$0.isEmpty}) {
                block("Review activities",j.tasks.enumerated().map{(j.checked.contains($0.offset) ? "Completed":"Pending")+"   /   "+$0.element}.joined(separator:"\n"))
            }
        }else{
            if !bill{block("Scope of work",j.scope);block("Deliverables and timing",j.delivery ?? "")}
            else{block("Service details",j.invoiceDetail ?? "")}
            fees()
            if bill{block("Payment instructions",j.terms)}
        }
        if !doc.strokes.isEmpty || doc.kind=="Proposal" || j.signatureSpace==true {approval()}
    }
}

private struct Stationery:Decodable {
    let company,business,languages,web,mailing:String
    let phones:[String:String]
    static let current:Stationery = {
        if let url=Bundle.main.url(forResource:"Stationery",withExtension:"json"),
           let data=try? Data(contentsOf:url),let value=try? JSONDecoder().decode(Stationery.self,from:data){return value}
        return Stationery(company:Team.name,business:"Demonstration copy",languages:"Sample records",web:Letters.shared.website,mailing:Letters.shared.mailing,phones:[:])
    }()
}
private struct Sender:Equatable,Codable {
    var key:String
    var name:String
    var role:String
    var email:String
    var phone:String
    init(_ person:String){
        key=person;name=person;role=""
        email=Letters.shared.addresses[person] ?? ""
        phone=Stationery.current.phones[person] ?? ""
    }
    var label:String {[name,role].filter{!$0.isEmpty}.joined(separator:", ")}
    var contact:String {[email,phone].filter{!$0.isEmpty}.joined(separator:"   ·   ")}
    var valid:Bool {
        !name.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty && Draft.valid(email)
            && name.count<=48 && role.count<=40 && phone.count<=30 && email.count<=78
            && ![label,contact].contains{$0.rangeOfCharacter(from:.newlines) != nil}
    }
}
private struct SenderFields:View {
    @Binding var person:Sender
    var body:some View {
        Picker("From",selection:Binding(get:{person.key},set:{person=Sender($0)})){
            ForEach(Team.owners,id:\.self){Text($0).tag($0)}
            Text("Custom").tag("")
        }.pickerStyle(.segmented)
        DisclosureGroup(person.label.isEmpty ? "Enter sender details":person.label){
            TextField("Sender name",text:$person.name).textContentType(.name)
            TextField("Title (optional)",text:$person.role)
            TextField("Work email",text:$person.email).keyboardType(.emailAddress).autocorrectionDisabled().textInputAutocapitalization(.never)
            TextField("Phone (optional)",text:$person.phone).keyboardType(.phonePad)
        }
        if !person.valid{Text("Add a name and valid work email. Keep the name under 49 characters, title under 41 and phone under 31.").font(.caption).foregroundStyle(peach)}
        else{Text(person.contact).font(.caption).foregroundStyle(quiet)}
    }
}
private enum RequestTemplate {
    static func render(_ sender:Sender)->Data? {
        guard sender.valid,let url=Bundle.main.url(forResource:"Request",withExtension:"pdf"),var data=try? Data(contentsOf:url) else{return nil}
        for i in 1...2{
            let content=i==1 ? Stationery.current.web+"   ·   "+sender.contact:sender.label+"   ·   "+sender.contact
            guard let encoded=content.data(using:.windowsCP1252) else{return nil}
            let hex=encoded.map{String(format:"%02X",$0)}.joined()
            let font=UIFont(name:"Helvetica",size:8.6) ?? .systemFont(ofSize:8.6)
            let measured=Double((content as NSString).size(withAttributes:[.font:font]).width)
            let width=i==1 ? 421.0:377.0
            let factor=min(1,width/max(1,measured))
            guard factor>=0.72 else{return nil}
            let x=i==1 ? 568-measured*factor:178
            let y=i==1 ? 716.0:108.5
            let position=String(format:"%.4f 0 0 1 %.3f %.1f",locale:Locale(identifier:"en_US_POSIX"),factor,x,y)
            let command="q 0.2 0.2 0.2 rg BT /F1 8.6 Tf "+position+" Tm <"+hex+"> Tj ET Q"
            let islot="%CONTACT"+String(i)
            let mark=Data(islot.padding(toLength:1200,withPad:" ",startingAt:0).utf8)
            guard command.utf8.count<1200,let range=data.range(of:mark) else{return nil}
            data.replaceSubrange(range,with:Data(command.padding(toLength:1200,withPad:" ",startingAt:0).utf8))
        }
        return data
    }
}
private struct StationeryMenu:View {
    @EnvironmentObject var d:Desk
    @Environment(\.dismiss) var dismiss
    @State var sender:Sender
    var choose:(Ticket)->Void
    @State private var search=""
    @State private var show=false
    @State private var problem=false
    @State private var data=Data()
    var body:some View{
        NavigationStack{
            Form{
                Section{
                    SenderFields(person:$sender)
                    Button{if let pdf=RequestTemplate.render(sender){data=pdf;show=true}else{problem=true}}label:{
                        Label("Preview client request form",systemImage:"doc.text.fill")
                    }.disabled(!sender.valid)
                }header:{Text("Blank form · From")}footer:{Text("Choose a sender for the blank request. For a client document, choose a job below and set From inside the job.")}
                .listRowBackground(panel)
                Section{
                    TextField("Search client or service",text:$search)
                    if d.tickets.isEmpty{Text("Create a job in Services first.").foregroundStyle(quiet)}
                    ForEach(d.tickets.filter{!$0.client.blocked && (search.isEmpty || $0.client.name.localizedCaseInsensitiveContains(search) || $0.job.title.localizedCaseInsensitiveContains(search))}){t in
                        Button{choose(t);dismiss()}label:{
                            VStack(alignment:.leading,spacing:4){
                                Text(t.client.name).bold()
                                Text(t.job.title+" · "+t.job.number).foregroundStyle(quiet).font(.caption)
                            }
                        }
                    }
                }header:{Text("Reports, proposals & invoices")}
                .listRowBackground(panel)
            }.scrollContentBackground(.hidden).background(ink).navigationTitle("Forms & DocuSign").navigationBarTitleDisplayMode(.inline)
            .toolbar{ToolbarItem(placement:.confirmationAction){Button("Close"){dismiss()}}}
            .alert("Form unavailable",isPresented:$problem){Button("OK"){}}message:{Text("Check your sender details. Use a shorter name or title with Western European characters.")}
            .navigationDestination(isPresented:$show){RequestPreview(data:data)}
        }
    }
}
private struct RequestPreview:View{
    let data:Data
    @State private var handoff=false
    var body:some View{
        VStack(spacing:12){
            PDFPreview(bytes:data).allowsHitTesting(false)
            Text("Blank preview. Share a copy to fill it in a PDF reader.").font(.footnote).foregroundStyle(quiet)
            HStack{
                ShareLink(item:PDFItem(bytes:data,name:"Request.pdf"),preview:SharePreview("Request form")){Label("Share",systemImage:"square.and.arrow.up")}
                Spacer()
                Button{handoff=true}label:{Label("DocuSign",systemImage:"signature")}.buttonStyle(.borderedProminent).foregroundStyle(ink)
            }.padding(.horizontal,24).padding(.bottom)
        }.background(ink).navigationTitle("Client request")
        .navigationDestination(isPresented:$handoff){Handoff(data:data,name:"Client-Request",client:nil)}
    }
}
private func acknowledgement(_ kind:String)->String{
    switch kind{
    case "Proposal":return "I am authorized to accept the scope, fees and terms in this proposal on behalf of the client."
    case "Invoice":return "I acknowledge receipt of this invoice. This signature does not confirm payment."
    default:return "I acknowledge receipt of this report on behalf of the client. This signature does not certify the findings."
    }
}

private struct HelpButton:View{
    @EnvironmentObject var d:Desk
    @Environment(\.scenePhase) var scene
    @State private var show=false
    var body:some View{
        Button{show=true}label:{
            HStack(spacing:14){
                Image(systemName:"questionmark.circle.fill").font(.title2).foregroundStyle(sea)
                VStack(alignment:.leading,spacing:4){
                    Text("Help").font(.headline)
                    Text("Search guides, forms and DocuSign").font(.caption).foregroundStyle(quiet)
                }
                Spacer();Image(systemName:"chevron.right").foregroundStyle(quiet)
            }.contentShape(Rectangle())
        }.sheet(isPresented:$show){
            HelpDesk().environmentObject(d).preferredColorScheme(.dark).tint(sea)
                .overlay{if d.locked || !d.connected || scene == .background {Shield().environmentObject(d)}}
        }
        #if targetEnvironment(simulator)
        .task{if ProcessInfo.processInfo.arguments.contains("--helpdesk"){show=true}}
        #endif
    }
}
private struct HelpTopic:Identifiable{
    let icon,title,body:String
    var id:String{title}
    init(_ icon:String,_ title:String,_ body:String){self.icon=icon;self.title=title;self.body=body}
    static let topics=[
        HelpTopic("signature","Request signatures with DocuSign","Open Services → Forms & DocuSign. Choose a job or the blank client form. In a job, select Report, Proposal or Invoice. Confirm From, then tap DocuSign. Review the PDF, tap Continue to DocuSign and save to Files.\n\nOpen DocuSign, attach that PDF to a new envelope and add the correct recipients. Position the signing and date fields. Review before sending. No file is uploaded automatically.\n\nReturn to the job, enter only the envelope ID and status, then tap Save. Check status in DocuSign and update it manually. Never paste signing links into the CRM."),
        HelpTopic("person.crop.circle","Choose who a PDF is from","Choose the sender under From. Expand the name to change the display name, title, email or phone. Custom starts blank. Selecting another sender resets the fields to that sender’s defaults. The assigned job owner stays unchanged.\n\nTap Save in a job to reuse those details for its documents. A blank client request uses a separate sender choice for that export. Changing From does not change your email account or DocuSign login."),
        HelpTopic("doc.text","Client request form","Go to Services → Forms & DocuSign. Select a sender, then Preview client request form. Share the blank PDF for the client to fill in a PDF reader or print it. The preview itself does not save typed answers. Collect and store the returned form separately."),
        HelpTopic("doc.richtext","Reports, proposals and invoices","Choose a job and set the document type. Expand Document details to enter dates and the client address. Reports use scope, findings and next steps. Add the checklist if appropriate. Proposals include scope, deliverables, fees and acceptance. Invoices use the service details, fees and payment instructions.\n\nEnter tax as a CAD amount, not a percentage. Confirm the tax label, dates, business name, scope and totals before sharing. Use one job per billing engagement. The document reference uses the job number. Sales pipeline amounts stay separate."),
        HelpTopic("pencil.tip","Sign in person","Open Preview → Sign. The client can read the approval statement, enter their name and title, and draw a signature. Save or share the signed copy before leaving. Signatures are embedded only in that copy. The app does not verify identity or sync signed documents. An invoice signature acknowledges receipt only."),
        HelpTopic("case.fill","Create and manage jobs","Choose Services → New job and select a client. Choose a checklist, assign a teammate, set the status and schedule an appointment in your local time. Add findings, then tap Save. Opening a preview does not save your edits.\n\nUse Mine to see your jobs. Done and Cancelled appear under Show closed. Export completed records before removal. Deleting a saved job affects both phones."),
        HelpTopic("shield.lefthalf.filled","Security Tools and imports","Open Security Tools from a job to add an approved summary to findings. Save the job to sync. Services → Tools is for a stand-alone review. Only the summary you add goes into the job. Keep credentials and original evidence out of the CRM.\n\nEmail Shield reads one DMARC XML or XML.gz report. Extract ZIP files first. Account reviews take UTF-8 CSV files with one row per account. For Microsoft use isMfaRegistered. For Google use is_2sv_enrolled and optionally is_2sv_enforced. Use true or false. The limit is 4 MB. Registration alone does not prove enforcement.\n\nInsurance readiness records evidence status. It does not certify eligibility."),
        HelpTopic("clock","Quick tools and incident planning","In Services → Tools, scroll below the four reviews. Email summarizes one supplied Authentication-Results header. Backup compares the time since a successful backup with a chosen target. Incident schedules check-ins for 72 hours. MFA calculates coverage from two counts. These tools work with the supplied data only."),
        HelpTopic("chart.bar.fill","Dashboard, pipeline and regions","Overview shows follow-ups and open work. Pipeline groups sales by stage. Tap a stage or region to filter leads. Use the filters to narrow by owner or priority. A won sale does not by itself create a job."),
        HelpTopic("person.2.fill","Leads and follow-ups","Use + to add a lead. Choose priority, owner, region and stage. Set a follow-up date for your next action. Save before opening jobs. Swipe left to archive. Restore in Settings → Archived leads. Archiving hides associated jobs. Do not contact disables contact and sharing actions.\n\nSettings → Follow-up reminders uses the phone’s local time for assigned lead reminders. Job appointments are separate."),
        HelpTopic("envelope.fill","English and French email","Open Email templates in Settings or on a lead. Choose a language and recipient, review the personalized greeting and signature, then copy the draft or review it in your mail app. Verify the From account. Mark the lead Sent only after sending."),
        HelpTopic("arrow.triangle.2.circlepath","Sync, conflicts and storage","While open, the app checks for changes about every 15 seconds. Tap Sync now in Settings. Wait for zero pending edits before installing updates, switching phones or disconnecting. Use the latest version on both phones.\n\nA conflict is resolved for an entire lead, including all jobs. Preserve any needed notes before choosing the phone or team version. If a record becomes too large, export completed work before removing old jobs or shortening entries. Signed PDFs remain separate."),
        HelpTopic("lock.fill","Pairing and device security","Use your own work account to get a one-time code. Only one phone per account can be paired. A new pairing replaces the previous phone. In Settings enable Face ID or passcode. Disconnect removes the local copy after sync. To revoke a lost phone, open the pairing page from another device. Revocation stops future sync but cannot erase offline copies.")
    ]
}
private struct HelpDesk:View{
    @Environment(\.dismiss) var dismiss
    @State private var query=""
    var matches:[HelpTopic] {
        HelpTopic.topics.filter{query.isEmpty || ($0.title+" "+$0.body).localizedCaseInsensitiveContains(query)}
    }
    var body:some View{
        NavigationStack{
            List{
                Section{
                    ForEach(matches){topic in
                        NavigationLink{
                            ScrollView{
                                VStack(alignment:.leading,spacing:20){
                                    Image(systemName:topic.icon).font(.largeTitle).foregroundStyle(sea)
                                    Text(topic.title).font(.title.bold())
                                    Text(topic.body).lineSpacing(5).textSelection(.enabled)
                                }.padding(22).frame(maxWidth:.infinity,alignment:.leading)
                            }.background(ink).navigationTitle("Help").navigationBarTitleDisplayMode(.inline)
                        }label:{Label(topic.title,systemImage:topic.icon).padding(.vertical,6)}
                    }
                    if matches.isEmpty{Text("No matching guides. Try “sync” or “invoice”.").foregroundStyle(quiet)}
                }header:{Text("Guides available offline")}
                .listRowBackground(panel)
            }.scrollContentBackground(.hidden).background(ink)
            .navigationTitle("Help").searchable(text:$query,prompt:"Search help")
            .toolbar{ToolbarItem(placement:.confirmationAction){Button("Done"){dismiss()}}}
            #if targetEnvironment(simulator)
            .task{if ProcessInfo.processInfo.arguments.contains("--helpdesk"){await readyForCapture("Help")}}
            #endif
        }
    }
}

private extension Lead {
    func summaryForConflict(_ key:String)->String {
        guard key=="jobs",let list=jobs else{return self[key].isEmpty ? "—":self[key]}
        if list.isEmpty{return "No jobs"}
        return list.map{j in
            [j.title,j.state,j.owner,j.when,j.scope,j.findings,j.next,j.fee,j.tax,j.terms,j.envelopeID ?? "",j.envelopeState ?? "",j.sender?.label ?? "",j.checked.map{String($0+1)}.joined(separator:",")].filter{!$0.isEmpty}.joined(separator:" · ")
        }.joined(separator:"\n")
    }
}
