// Standalone C++20 ground-truth demo target for StructLens.
// Compile with MSVC (`/GR /O2`) or GCC/Clang (`-O2 -frtti`) and attach StructLens
// to the printed PID and object pointer!

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

namespace Game {

struct Vec3 {
    float x, y, z;
};

class Component {
public:
    virtual ~Component() = default;
    virtual int32_t GetCapacity() const = 0;
};

class Inventory : public Component {
public:
    int32_t capacity = 32;
    float carry_weight = 14.75f;
    const char* label = "Backpack_Epic";

    int32_t GetCapacity() const override { return capacity; }
    virtual float GetCarryWeight() const { return carry_weight; }
};

class Entity {
public:
    virtual ~Entity() = default;
    virtual float GetHealth() const = 0;
};

class CombatActor : public Entity {
public:
    virtual float GetMaxHealth() const = 0;
    virtual float TakeDamage(float dmg) = 0;
};

class Player : public CombatActor {
public:
    uint64_t reserved_pad[2] = {0, 0};
    float health = 95.0f;
    float max_health = 100.0f;
    uint32_t team_id = 1;
    uint32_t flags = 0x00000005;
    Inventory* inventory = nullptr;
    Vec3 position{12.5f, 64.0f, -8.25f};
    bool is_alive = true;
    std::atomic<uint32_t> tick_counter{1};
    std::string player_name = "Valeria";
    std::vector<uint32_t> item_ids{101, 205, 309, 412};

    float GetHealth() const override { return health; }
    float GetMaxHealth() const override { return max_health; }

    float TakeDamage(float dmg) override {
        health -= dmg;
        if (health <= 0.0f) health = max_health;
        return health;
    }

    virtual bool CheckState() const {
        return (team_id == 1) && ((flags & 0x4u) != 0) && is_alive;
    }

    virtual void TickPhysics(float dt) {
        position.x += dt;
        position.y += dt * 0.5f;
        position.z -= dt;
        tick_counter.fetch_add(1, std::memory_order_relaxed);
    }
};

} // namespace Game

int main() {
    auto* inv = new Game::Inventory();
    auto* player = new Game::Player();
    player->inventory = inv;

    std::printf(
        "{\"player_addr\": \"%p\", \"inventory_addr\": \"%p\", \"sizeof_player\": %zu}\n",
        static_cast<void*>(player),
        static_cast<void*>(inv),
        sizeof(Game::Player)
    );
    std::fflush(stdout);

    for (int i = 0; i < 10000; ++i) {
        volatile float h = player->TakeDamage(0.5f);
        volatile bool ok = player->CheckState();
        player->TickPhysics(0.25f);
        (void)h;
        (void)ok;
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }

    delete player;
    delete inv;
    return 0;
}
