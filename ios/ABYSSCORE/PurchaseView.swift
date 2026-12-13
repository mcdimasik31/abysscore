import SwiftUI

struct PurchaseSubscription:Decodable {
    let planCode:String;let lifetime:Bool;let daysRemaining:Int?
}
struct PurchasePlan:Decodable,Identifiable {
    let code:String;let keyLimit:Int
    var id:String{code}
}
struct PurchaseQuote:Decodable,Identifiable {
    let planCode:String;let days:Int;let amountMinor:Int;let currency:String
    var id:String{planCode+"-"+String(days)}
}
struct PurchaseOrder:Decodable,Identifiable {
    let id:String;let planCode:String;let days:Int;let amountMinor:Int;let status:String;let expiresAt:String
}
struct PurchaseEvent:Decodable,Identifiable {
    let id:String;let kind:String;let createdAt:String
}
struct PurchaseCenter:Decodable {
    let subscription:PurchaseSubscription;let plans:[PurchasePlan];let prices:[PurchaseQuote];let orders:[PurchaseOrder];let events:[PurchaseEvent]
    static var fixture:Self {
        let terms=[7,14,30,60,90,180,360]
        let standard=[90,150,290,490,690,1190,2390],family=[180,300,490,690,890,1590,3190]
        let prices=terms.enumerated().flatMap{index,days in
            [PurchaseQuote(planCode:"standard",days:days,amountMinor:standard[index]*100,currency:"RUB"),PurchaseQuote(planCode:"family",days:days,amountMinor:family[index]*100,currency:"RUB")]
        }
        return Self(subscription:PurchaseSubscription(planCode:"none",lifetime:false,daysRemaining:0),
            plans:[PurchasePlan(code:"standard",keyLimit:5),PurchasePlan(code:"family",keyLimit:10)],prices:prices,orders:[],events:[])
    }
}
struct PurchaseView:View {
    let accountID:String;let dark:Bool;let preview:Bool;let back:()->Void;let devices:()->Void;let changed:()->Void
    @State private var center:PurchaseCenter?
    @State private var plan="standard"
    @State private var days=30
    @State private var busy=false
    @State private var visible=true
    @State private var worker:Task<Void,Never>?
    @State private var notice=""
    @State private var confirming=false
    @State private var confirmationText=""
    @State private var operation:(()->Void)?
    private var ink:Color{dark ? .white:.black}
    private var paper:Color{dark ? .black:.white}
    private var panel:Color{Color(white:dark ? 0.13:0.94)}
    private var plans:[PurchasePlan]{
        guard let center else{return []}
        return center.plans.filter{(($0.code=="standard" && $0.keyLimit==5)||($0.code=="family" && $0.keyLimit==10)) && (center.subscription.planCode=="none" || center.subscription.planCode==$0.code)}
    }
    private var offers:[PurchaseQuote]{center?.prices.filter{$0.planCode==plan && [7,14,30,60,90,180,360].contains($0.days) && $0.currency=="RUB" && (1...100000000).contains($0.amountMinor)}.sorted{$0.days<$1.days} ?? []}
    private var quote:PurchaseQuote?{offers.first{$0.days==days}}
    private var pending:Bool{center?.orders.contains{$0.status=="pending"} ?? false}
    private func title(_ code:String)->String{switch code{case "standard":return "STANDART";case "family":return "FAMILY";case "none":return "Нет подписки";default:return code.uppercased()}}
    private func money(_ minor:Int)->String{minor%100==0 ? "\(minor/100) ₽":String(format:"%d,%02d ₽",minor/100,minor%100)}
    private func status(_ value:String)->String{switch value{case "pending":return "Ожидает оплаты";case "confirmed":return "Оплата подтверждена";case "cancelled":return "Отменён";case "expired":return "Срок заказа истёк";default:return "Неизвестный статус"}}
    var body:some View {
        ScrollView{
            VStack(spacing:14){
                Text("Покупка подписки").font(.manrope(size:26,weight:.bold))
                Text(preview ? "Предпросмотр — реальный заказ недоступен":busy ? "Выполняется запрос…":notice).font(.manrope(size:14))
                action("Назад",enabled:true,run:back)
                action("Активировать ключ или приглашение",enabled:true,run:devices)
                if let center{
                    card{
                        Text("Моя подписка").font(.manrope(size:18,weight:.bold))
                        Text(title(center.subscription.planCode)).font(.manrope(size:20,weight:.bold))
                        if center.subscription.planCode != "none" {Text(center.subscription.lifetime ? "Бессрочно":"Осталось дней: \(center.subscription.daysRemaining ?? 0)")}
                        if center.subscription.lifetime{Text("Продление не требуется.")}
                    }
                    if !center.subscription.lifetime && !plans.isEmpty{
                        card{
                            Text("Выберите тариф").font(.manrope(size:18,weight:.bold))
                            HStack(spacing:8){ForEach(plans){item in choice(title(item.code)+"\n\(item.keyLimit) устройств",chosen:plan==item.code){plan=item.code;days=30;normalize()}}}
                            Text("Срок подписки").font(.manrope(size:18,weight:.bold))
                            LazyVGrid(columns:[GridItem(.flexible()),GridItem(.flexible())],spacing:8){
                                ForEach(offers){offer in choice("\(offer.days) дн.\n"+money(offer.amountMinor),chosen:days==offer.days){days=offer.days}}
                            }
                        }
                        card{
                            Text("Итого")
                            Text(quote.map{money($0.amountMinor)} ?? "—").font(.manrope(size:30,weight:.bold))
                            Text("Заказ действует 24 часа. Онлайн-оплата пока не подключена.").font(.manrope(size:14))
                            action(center.subscription.planCode=="none" ? "Оформить заказ":"Оформить продление",enabled:!preview && !busy && !pending && quote != nil){
                                if let quote{confirm("Создать заказ: "+title(quote.planCode)+", \(quote.days) дн., "+money(quote.amountMinor)+"? Деньги не списываются."){
                                    load{_=try await DeviceAccess.account(accountID,"v1/orders",method:"POST",body:["planCode":quote.planCode,"days":quote.days,"amountMinor":quote.amountMinor,"currency":quote.currency])}
                                }}
                            }
                        }
                    }else if !center.subscription.lifetime{Text("Новый каталог недоступен для текущего тарифа. Обновите данные.")}
                    card{
                        Text("Мои заказы").font(.manrope(size:18,weight:.bold))
                        if center.orders.isEmpty{Text("Заказов пока нет")}
                        ForEach(center.orders){order in
                            Text(title(order.planCode)+" · \(order.days) дн. · "+money(order.amountMinor)).font(.manrope(size:15,weight:.bold))
                            Text(status(order.status))
                            if order.status=="pending"{
                                Text("Действует до "+String(order.expiresAt.replacingOccurrences(of:"T",with:" ").prefix(16))+" UTC").font(.manrope(size:14))
                                action("Отменить заказ",enabled:!preview && !busy){confirm("Отменить неоплаченный заказ?"){load{_=try await DeviceAccess.account(accountID,"v1/orders/"+order.id+"/cancel",method:"POST")}}}
                            }
                        }
                    }
                    card{
                        Text("История подписки").font(.manrope(size:18,weight:.bold))
                        if center.events.isEmpty{Text("История пока пуста")}
                        ForEach(center.events){event in
                            Text(eventTitle(event.kind)+" · "+String(event.createdAt.prefix(10)))
                        }
                    }
                }
                action("Обновить",enabled:!preview && !busy){load()}
            }.font(.manrope(size:15)).multilineTextAlignment(.center).padding(20).frame(maxWidth:520).frame(maxWidth:.infinity)
        }.padding(.vertical,24).foregroundStyle(ink).background(paper)
        .onAppear{visible=true}
        .task{if preview{center = .fixture;normalize()}else{load()}}
        .onDisappear{visible=false;worker?.cancel();operation=nil}
        .confirmationDialog(confirmationText,isPresented:$confirming,titleVisibility:.visible){
            Button("Продолжить"){let work=operation;operation=nil;work?()}
            Button("Отмена",role:.cancel){operation=nil}
        }
    }
    private func eventTitle(_ value:String)->String{switch value{case "grant":return "Выдана";case "renew":return "Продлена";case "upgrade":return "Изменена";case "cancel":return "Отменена";default:return "Изменение"}}
    private func normalize(){
        if !plans.contains(where:{$0.code==plan}){plan=plans.first?.code ?? ""}
        if !offers.contains(where:{$0.days==days}){days=offers.first?.days ?? 0}
    }
    private func card<Content:View>(@ViewBuilder content:()->Content)->some View{
        VStack(spacing:10,content:content).padding(14).frame(maxWidth:.infinity).background(panel,in:RoundedRectangle(cornerRadius:18))
    }
    private func action(_ value:String,enabled:Bool,run:@escaping()->Void)->some View{
        Button(action:run){Text(value).font(.manrope(size:15,weight:.semibold)).foregroundStyle(paper).padding(10).frame(maxWidth:.infinity,minHeight:48).background(ink,in:RoundedRectangle(cornerRadius:14))}
            .buttonStyle(.plain).disabled(!enabled).opacity(enabled ? 1:0.45)
    }
    private func choice(_ value:String,chosen:Bool,run:@escaping()->Void)->some View{
        Button(action:run){Text(value).font(.manrope(size:15,weight:.semibold)).foregroundStyle(chosen ? paper:ink).padding(8).frame(maxWidth:.infinity,minHeight:54).background(chosen ? ink:paper,in:RoundedRectangle(cornerRadius:14))}
            .buttonStyle(.plain).disabled(busy).accessibilityAddTraits(chosen ? .isSelected:[])
    }
    private func confirm(_ text:String,run:@escaping()->Void){confirmationText=text;operation=run;confirming=true}
    private func errorMessage(_ error:Error)->String{
        switch (error as? AuthError)?.code{
        case "price_changed":return "Цена изменилась. Проверьте обновлённую стоимость."
        case "pending_order_exists":return "У вас уже есть неоплаченный заказ."
        case "paid_plan_change_unavailable":return "Смена действующего тарифа через покупку пока недоступна."
        case "lifetime_subscription_active":return "У вас бессрочная подписка."
        case "order_unavailable":return "Заказ больше недоступен."
        case "subscription_term_limit":return "Достигнут максимальный срок подписки."
        default:return DeviceAccess.message(error)
        }
    }
    private func load(_ mutation:(()async throws->Void)?=nil){
        guard !busy,!preview else{return};busy=true;notice=""
        worker=Task{ @MainActor in
            var failure:Error?
            do{try await mutation?()}catch{failure=error}
            guard visible,!Task.isCancelled else{busy=false;return}
            do{
                let next=try JSONDecoder().decode(PurchaseCenter.self,from:await DeviceAccess.account(accountID,"v1/subscription/center"))
                guard visible,!Task.isCancelled else{busy=false;return}
                center=next;normalize()
            }catch{center=nil;if failure==nil{failure=error}}
            guard visible,!Task.isCancelled else{busy=false;return}
            notice=failure.map(errorMessage) ?? (mutation==nil ? "":"Заказы обновлены")
            busy=false;changed()
        }
    }
}
