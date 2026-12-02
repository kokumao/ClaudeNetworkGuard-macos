import Foundation
protocol GuardRelay: AnyObject {
    var id: UUID { get }
    func start()
    func cancel()
}
