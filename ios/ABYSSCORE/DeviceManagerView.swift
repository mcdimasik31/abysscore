import SwiftUI
import UIKit

struct DeviceManagerView:View {
    let accountID:String;let dark:Bool;let preview:Bool;let back:()->Void;let changed:()->Void
    @State private var info:AccessInfo?
    @State private var invitations:[InvitationRow]=[]
    @State private var local:LocalDevice?
    @State private var secret:String?
    @State private var notice=""
    @State private var profileStatus="VPN-профиль ещё не проверен."
    @State private var busy=false
    @State private var visible=true
    @State private var worker:Task<Void,Never>?
    @State private var mode:String?
    @State private var password=""
    @State private var otp=""
    @State private var code=""
    @State private var name=UIDevice.current.model
    @State private var confirmAction:(()->Void)?
    @State private var confirmText=""
    @State private var confirmation=false
    private var ink:Color{dark ? .white:.black}
    private var paper:Color{dark ? .black:.white}
    private var panel:Color{Color(white:dark ? 0.13:0.94)}
    var body:some View {
        ScrollView {
            VStack(spacing:14){
                Text("Устройства и доступ").font(.manrope(size:26,weight:.bold)).multilineTextAlignment(.center)
                Text(preview ? "Предпросмотр — операции недоступны":busy ? "Выполняется запрос…":notice).font(.manrope(size:14)).multilineTextAlignment(.center)
                action("Назад",always:true,run:back)
                if let info {
                    card {
                        Text("Моя подписка").font(.manrope(size:18,weight:.bold))
                        Text("Занято \(info.devices.count) из \(info.deviceLimit) · Свободно \(max(0,info.deviceLimit-info.devices.count))")
                        Text(local == nil ? "Это устройство: не активировано":"Это устройство: активировано").font(.manrope(size:15,weight:.semibold))
                    }
                    card{
                        Text("Персональный VPN-профиль").font(.manrope(size:18,weight:.bold))
                        Text(profileStatus)
                        if local != nil{
                            action("Запросить VPN-профиль"){mutate{profileStatus=try await ManagedVpnProfile.inspect(accountID,create:true);return nil}}
                            action("Проверить VPN-профиль"){mutate{profileStatus=try await ManagedVpnProfile.inspect(accountID,create:false);return nil}}
                        }else{Text("Активируйте устройство перед запросом профиля.")}
                    }
                    if let secret {
                        card {
                            Text("Код показан один раз").font(.manrope(size:15,weight:.bold))
                            Text(secret).font(.manrope(size:18,weight:.bold)).textSelection(.disabled).lineLimit(1).minimumScaleFactor(0.65)
                            action("Копировать"){UIPasteboard.general.setItems([[UTTypePlainText:secret]],options:[.localOnly:true,.expirationDate:Date().addingTimeInterval(60)])}
                            action("Скрыть код"){self.secret=nil}
                        }
                    }
                    card {
                        Text(info.hasKey ? "Ключ доступа · формат \(info.keyVersion ?? 1)":"Ключ ещё не создан").font(.manrope(size:16,weight:.bold))
                        if info.deviceLimit>0 {
                            action(info.hasKey ? "Перевыпустить ключ":"Создать ключ"){mode="key"}
                            action("Создать приглашение"){confirm("Новое приглашение аннулирует предыдущий неиспользованный код."){mutate{
                                struct Issued:Decodable{let key:String}
                                return try JSONDecoder().decode(Issued.self,from:await DeviceAccess.account(accountID,"v1/access/invitations",method:"POST")).key
                            }}}
                        }
                        action("Активировать свой ключ"){mode="owner"}
                        action("Принять приглашение"){mode="invite"}
                    }
                    if let mode {
                        card {
                            Text(mode=="key" ? "Выдать новый ключ":mode=="invite" ? "Принять приглашение":"Активировать ключ").font(.manrope(size:18,weight:.bold))
                            if mode=="key" {
                                SecureField("Текущий пароль",text:$password).textContentType(.password).padding(10).background(paper,in:RoundedRectangle(cornerRadius:10))
                                TextField("Код 2FA (если включён)",text:$otp).keyboardType(.numberPad).padding(10).background(paper,in:RoundedRectangle(cornerRadius:10))
                            }else{
                                TextField("24 символа",text:$code).textInputAutocapitalization(.characters).autocorrectionDisabled().padding(10).background(paper,in:RoundedRectangle(cornerRadius:10))
                                TextField("Название устройства",text:$name).padding(10).background(paper,in:RoundedRectangle(cornerRadius:10))
                            }
                            action("Продолжить"){submit(mode)}
                            action("Отмена"){clearFields()}
                        }
                    }
                    card {
                        Text("Устройства моей подписки").font(.manrope(size:18,weight:.bold))
                        if info.devices.isEmpty {Text("Нет устройств")}
                        ForEach(info.devices){item in
                            Text(item.name+" · "+(item.recipientUsername ?? "Старое устройство"))
                            action("Удалить устройство"){remove(item)}
                        }
                    }
                    card {
                        Text("Полученный доступ").font(.manrope(size:18,weight:.bold))
                        if info.receivedDevices.isEmpty{Text("Нет полученных приглашений")}
                        ForEach(info.receivedDevices){item in
                            Text(item.name+" · "+(item.entitled==true ? "Доступ активен":"Доступ недоступен"))
                            action("Отказаться от доступа"){remove(item)}
                        }
                    }
                    card {
                        Text("История приглашений").font(.manrope(size:18,weight:.bold))
                        ForEach(invitations){item in
                            Text(item.title+" · "+String(item.expiresAt.prefix(10)))
                            if item.status=="pending"{action("Отозвать"){confirm("Отозвать приглашение?"){mutate{_=try await DeviceAccess.account(accountID,"v1/access/invitations/"+item.id,method:"DELETE");return nil}}}}
                        }
                    }
                }
                action("Обновить"){mutate{return nil}}
            }.font(.manrope(size:15)).multilineTextAlignment(.center).padding(20).frame(maxWidth:520).frame(maxWidth:.infinity)
        }.foregroundStyle(ink).background(paper).safeAreaPaddingCompat()
        .task {
            if preview{info=AccessInfo(deviceLimit:10,hasKey:true,keyVersion:2,devices:[AccessDeviceRow(id:"1",name:"Мой телефон",recipientUsername:"Владелец"),AccessDeviceRow(id:"2",name:"Android",recipientUsername:"Участник")],receivedDevices:[])}
            else{mutate{return nil}}
        }
        .onAppear{visible=true}
        .onDisappear{visible=false;worker?.cancel();secret=nil;clearFields();confirmAction=nil}
        .confirmationDialog(confirmText,isPresented:$confirmation,titleVisibility:.visible){
            Button("Продолжить",role:.destructive){let action=confirmAction;confirmAction=nil;action?()}
            Button("Отмена",role:.cancel){confirmAction=nil}
        }
    }
    private var UTTypePlainText:String{"public.utf8-plain-text"}
    private func card<Content:View>(@ViewBuilder content:()->Content)->some View {
        VStack(spacing:10,content:content).padding(14).frame(maxWidth:.infinity).background(panel,in:RoundedRectangle(cornerRadius:18))
    }
    private func action(_ title:String,always:Bool=false,run:@escaping()->Void)->some View {
        Button(action:run){Text(title).font(.manrope(size:15,weight:.semibold)).foregroundStyle(paper).padding(.horizontal,12).padding(.vertical,8).frame(maxWidth:.infinity,minHeight:48).background(ink,in:RoundedRectangle(cornerRadius:14))}
            .buttonStyle(.plain).disabled(!always&&(busy||preview)).opacity(!always&&(busy||preview) ? 0.45:1)
    }
    private func confirm(_ text:String,run:@escaping()->Void){confirmText=text;confirmAction=run;confirmation=true}
    private func remove(_ item:AccessDeviceRow){confirm("Удалить устройство «"+item.name+"»? Его VPN-доступ будет отозван."){mutate{_=try await DeviceAccess.account(accountID,"v1/access/devices/"+item.id,method:"DELETE");return nil}}}
    private func clearFields(){mode=nil;password="";otp="";code=""}
    private func submit(_ mode:String){
        if mode=="key"{
            var values=["currentPassword":password];if !otp.isEmpty{values["otp"]=otp}
            clearFields()
            mutate{
                struct Issued:Decodable{let accessKey:String}
                return try JSONDecoder().decode(Issued.self,from:await DeviceAccess.account(accountID,"v1/access/key",method:"POST",body:values)).accessKey
            }
        }else{
            let key=code.trimmingCharacters(in:.whitespacesAndNewlines),deviceName=name
            clearFields();mutate{try await DeviceAccess.activate(accountID,key:key,invite:mode=="invite",name:deviceName);return nil}
        }
    }
    private func mutate(_ operation:@escaping()async throws->String?){
        guard !busy,!preview else{return};busy=true;secret=nil;notice=""
        worker=Task { @MainActor in
            var failure:Error?
            var issued:String?
            do{issued=try await operation()}catch{failure=error}
            guard visible,!Task.isCancelled else{busy=false;return}
            secret=issued
            do{
                info=try JSONDecoder().decode(AccessInfo.self,from:await DeviceAccess.account(accountID,"v1/access"))
                invitations=try JSONDecoder().decode(InvitationList.self,from:await DeviceAccess.account(accountID,"v1/access/invitations")).invitations
                local=try await DeviceAccess.current(accountID)
            }catch{if failure==nil{failure=error}}
            guard visible,!Task.isCancelled else{secret=nil;busy=false;return}
            notice=failure.map(DeviceAccess.message) ?? "Данные обновлены"
            busy=false;changed()
        }
    }
}
private extension View {
    func safeAreaPaddingCompat()->some View {self.padding(.vertical,24)}
}
