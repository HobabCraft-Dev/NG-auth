package me.simpleauth;

import io.papermc.paper.event.player.AsyncChatEvent;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextColor;
import net.kyori.adventure.text.format.TextDecoration;
import org.bukkit.Location;
import org.bukkit.Sound;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Entity;
import org.bukkit.entity.Player;
import org.bukkit.event.Cancellable;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.entity.EntityPickupItemEvent;
import org.bukkit.event.entity.EntityTargetEvent;
import org.bukkit.event.entity.FoodLevelChangeEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryDragEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.*;
import org.bukkit.plugin.Plugin;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.scheduler.BukkitRunnable;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.File;
import java.io.IOException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class SimpleAuth extends JavaPlugin implements Listener {

    private record Account(String name, String salt, String hash) {}

    private static final int MIN_LENGTH = 6;
    private static final int MAX_TRIES = 3;
    private static final long LOCK_MILLIS = 5 * 60 * 1000L;
    private static final Set<String> ADMIN_COMMANDS =
            Set.of("changepass", "changepassword", "cp", "change", "checkpass");

    private final Map<String, Account> accounts = new ConcurrentHashMap<>();
    private final Set<UUID> loggedIn = ConcurrentHashMap.newKeySet();
    private final Set<UUID> busy = new HashSet<>();
    private final Map<String, Integer> fails = new HashMap<>();
    private final Map<String, Long> locked = new ConcurrentHashMap<>();
    private File file;

    @Override
    public void onEnable() {
        getDataFolder().mkdirs();
        file = new File(getDataFolder(), "users.yml");
        load();
        getServer().getPluginManager().registerEvents(this, this);
        // keep the prompt on screen until the player logs in
        getServer().getScheduler().runTaskTimer(this, () -> {
            for (Player p : getServer().getOnlinePlayers()) {
                // wait 2s after join so premium players don't see a flash of it
                if (locked(p) && !recentlyJoined(p)) prompt(p);
            }
        }, 20L, 20L);
        getServer().getScheduler().runTaskLater(this, this::hookFastLogin, 40L);
    }

    private final Map<UUID, Long> joinedAt = new HashMap<>();

    private boolean recentlyJoined(Player p) {
        return System.currentTimeMillis() - joinedAt.getOrDefault(p.getUniqueId(), 0L) < 2000;
    }

    // ---------- FastLogin (premium detection) ----------

    private void hookFastLogin() {
        Plugin fastLogin = getServer().getPluginManager().getPlugin("FastLogin");
        if (fastLogin == null || !fastLogin.isEnabled()) {
            getLogger().warning("FastLogin not found: premium auto-login is OFF.");
            return;
        }
        try {
            Object core = fastLogin.getClass().getMethod("getCore").invoke(fastLogin);
            for (Method m : core.getClass().getMethods()) {
                if (!m.getName().equals("setAuthPluginHook") || m.getParameterCount() != 1) continue;
                Class<?> type = m.getParameterTypes()[0];
                Object hook = Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
                        (self, method, args) -> switch (method.getName()) {
                            case "isRegistered" -> accounts.containsKey(key((String) args[0]));
                            case "forceLogin" -> forceLogin((Player) args[0]);
                            case "forceRegister" -> forceRegister((Player) args[0], (String) args[1]);
                            case "equals" -> self == args[0];
                            case "hashCode" -> System.identityHashCode(self);
                            default -> "SimpleAuthHook";
                        });
                m.invoke(core, hook);
                getLogger().info("Hooked into FastLogin.");
                return;
            }
            getLogger().severe("This FastLogin version is not supported.");
        } catch (ReflectiveOperationException e) {
            getLogger().severe("Could not hook FastLogin: " + e);
        }
    }

    private boolean forceLogin(Player p) {
        getServer().getScheduler().runTask(this, () -> {
            if (p.isOnline()) succeed(p);
        });
        return true;
    }

    private boolean forceRegister(Player p, String password) {
        String salt = newSalt();
        String hash = hash(password, salt);
        getServer().getScheduler().runTask(this, () -> {
            accounts.put(key(p.getName()), new Account(p.getName(), salt, hash));
            save();
            if (p.isOnline()) succeed(p);
        });
        return true;
    }

    // ---------- login / register ----------

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        // players are handled in onCommandTyped so passwords are not logged
        if (!(sender instanceof Player)) admin(sender, command.getName().toLowerCase(Locale.ROOT), args);
        return true;
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onCommandTyped(PlayerCommandPreprocessEvent e) {
        String[] parts = e.getMessage().substring(1).trim().split("\\s+");
        String cmd = parts[0].toLowerCase(Locale.ROOT);
        if (cmd.startsWith("simpleauth:")) cmd = cmd.substring("simpleauth:".length());
        Player p = e.getPlayer();
        if (ADMIN_COMMANDS.contains(cmd)) {
            e.setCancelled(true); // keeps passwords out of the server log
            if (!locked(p)) admin(p, cmd, Arrays.copyOfRange(parts, 1, parts.length));
            return;
        }
        boolean auth = cmd.equals("login") || cmd.equals("register");
        if (!auth) {
            if (locked(p)) e.setCancelled(true);
            return;
        }
        e.setCancelled(true);
        if (!locked(p) || busy.contains(p.getUniqueId())) return;

        Account account = accounts.get(key(p.getName()));
        if (cmd.equals("register")) {
            if (account != null || parts.length != 3 || !parts[1].equals(parts[2])
                    || parts[1].length() < MIN_LENGTH) {
                p.sendMessage(Component.text("/register <password> <password>  (min " + MIN_LENGTH + ")", NamedTextColor.RED));
                return;
            }
        } else if (account == null || parts.length != 2) {
            return;
        }

        String password = parts[1];
        String salt = account == null ? newSalt() : account.salt();
        busy.add(p.getUniqueId());
        getServer().getScheduler().runTaskAsynchronously(this, () -> {
            String hash = hash(password, salt); // slow on purpose, so off the main thread
            getServer().getScheduler().runTask(this, () -> {
                busy.remove(p.getUniqueId());
                if (!p.isOnline() || !locked(p)) return;
                if (account == null) {
                    accounts.put(key(p.getName()), new Account(p.getName(), salt, hash));
                    save();
                    succeed(p);
                } else if (MessageDigest.isEqual(hash.getBytes(), account.hash().getBytes())) {
                    succeed(p);
                } else {
                    wrongPassword(p);
                }
            });
        });
    }

    // ---------- admin commands ----------

    private void admin(CommandSender sender, String cmd, String[] args) {
        if (!sender.hasPermission("simpleauth.admin")) {
            sender.sendMessage(Component.text("No permission.", NamedTextColor.RED));
            return;
        }
        if (cmd.equals("change")) { // "/change password <player> <new>"
            if (args.length == 0 || !args[0].equalsIgnoreCase("password")) {
                sender.sendMessage("/change password <player> <new password>");
                return;
            }
            args = Arrays.copyOfRange(args, 1, args.length);
        }
        boolean check = cmd.equals("checkpass");
        if (args.length != 2) {
            sender.sendMessage(check ? "/checkpass <player> <password>" : "/changepass <player> <new password>");
            return;
        }
        Account account = accounts.get(key(args[0]));
        if (account == null) {
            sender.sendMessage(Component.text("This player is not registered.", NamedTextColor.RED));
            return;
        }
        String password = args[1];
        if (!check && password.length() < MIN_LENGTH) {
            sender.sendMessage(Component.text("Minimum " + MIN_LENGTH + " characters.", NamedTextColor.RED));
            return;
        }
        String salt = check ? account.salt() : newSalt();
        getServer().getScheduler().runTaskAsynchronously(this, () -> {
            String hash = hash(password, salt);
            getServer().getScheduler().runTask(this, () -> {
                if (check) {
                    boolean ok = MessageDigest.isEqual(hash.getBytes(), account.hash().getBytes());
                    sender.sendMessage(ok
                            ? Component.text("ᴘᴀꜱꜱᴡᴏʀᴅ ɪꜱ ᴄᴏʀʀᴇᴄᴛ", NamedTextColor.GREEN)
                            : Component.text("ᴘᴀꜱꜱᴡᴏʀᴅ ɪꜱ ɪɴᴄᴏʀʀᴇᴄᴛ", NamedTextColor.RED));
                } else {
                    accounts.put(key(account.name()), new Account(account.name(), salt, hash));
                    save();
                    getLogger().info(sender.getName() + " changed the password of " + account.name());
                    sender.sendMessage(Component.text("Password changed.", NamedTextColor.GREEN));
                }
            });
        });
    }

    private void wrongPassword(Player p) {
        String ip = ip(p);
        int count = fails.merge(ip, 1, Integer::sum);
        if (count >= MAX_TRIES) {
            fails.remove(ip);
            locked.put(ip, System.currentTimeMillis() + LOCK_MILLIS);
            p.kick(red("This account is registered!"));
        } else {
            p.sendMessage(red("Wrong password!"));
        }
    }

    private void succeed(Player p) {
        if (!loggedIn.add(p.getUniqueId())) return;
        fails.remove(ip(p));
        p.playSound(p.getLocation(), Sound.ENTITY_PLAYER_LEVELUP, 1f, 1.2f);
        showDone(p);
    }

    private void prompt(Player p) {
        String text = accounts.containsKey(key(p.getName()))
                ? "/login <password>" : "/register <password> <password>";
        p.sendActionBar(red(text));
    }

    // "done!" stays green, then fades to dark
    private void showDone(Player p) {
        int[] colors = {0x55FF55, 0x55FF55, 0x55FF55, 0x55FF55, 0x55FF55, 0x55FF55, 0x55FF55, 0x55FF55,
                0x47D647, 0x39AD39, 0x2B842B, 0x1D5B1D, 0x103210};
        new BukkitRunnable() {
            int step = 0;

            @Override
            public void run() {
                if (!p.isOnline() || step >= colors.length) {
                    if (p.isOnline()) p.sendActionBar(Component.empty());
                    cancel();
                    return;
                }
                p.sendActionBar(Component.text("done!", TextColor.color(colors[step++]), TextDecoration.BOLD));
            }
        }.runTaskTimer(this, 0L, 4L);
    }

    private Component red(String text) {
        return Component.text(text, NamedTextColor.RED, TextDecoration.BOLD);
    }

    // ---------- join / quit ----------

    @EventHandler
    public void onPreLogin(AsyncPlayerPreLoginEvent e) {
        String name = e.getName();
        Account account = accounts.get(key(name));
        Long until = locked.get(e.getAddress().getHostAddress());
        String reason = null;
        if (until != null && until > System.currentTimeMillis()) reason = "Too many wrong passwords. Try later.";
        else if (account != null && !account.name().equals(name)) reason = "Use this username: " + account.name();
        // stop a second client from kicking the real player
        else if (getServer().getOnlinePlayers().stream().anyMatch(p -> p.getName().equalsIgnoreCase(name)))
            reason = "This account is already online!";
        if (reason != null) e.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, red(reason));
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onJoin(PlayerJoinEvent e) {
        loggedIn.remove(e.getPlayer().getUniqueId());
        joinedAt.put(e.getPlayer().getUniqueId(), System.currentTimeMillis());
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent e) {
        UUID id = e.getPlayer().getUniqueId();
        loggedIn.remove(id);
        joinedAt.remove(id);
        busy.remove(id);
    }

    // ---------- freeze until logged in ----------

    private boolean locked(Entity entity) {
        return entity instanceof Player p && !loggedIn.contains(p.getUniqueId());
    }

    private void block(Entity who, Cancellable event) {
        if (locked(who)) event.setCancelled(true);
    }

    @EventHandler
    public void onMove(PlayerMoveEvent e) {
        if (!locked(e.getPlayer())) return;
        Location from = e.getFrom(), to = e.getTo();
        // looking around and falling are allowed, walking and jumping are not
        if (from.getX() != to.getX() || from.getZ() != to.getZ() || to.getY() > from.getY()) {
            Location back = from.clone();
            back.setYaw(to.getYaw());
            back.setPitch(to.getPitch());
            e.setTo(back);
        }
    }

    @EventHandler(priority = EventPriority.LOWEST) public void a(AsyncChatEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void b(PlayerInteractEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void c(PlayerInteractEntityEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void d(PlayerInteractAtEntityEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void f(BlockBreakEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void g(BlockPlaceEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void h(PlayerDropItemEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void i(EntityPickupItemEvent e) { block(e.getEntity(), e); }
    @EventHandler public void j(InventoryClickEvent e) { block(e.getWhoClicked(), e); }
    @EventHandler public void k(InventoryDragEvent e) { block(e.getWhoClicked(), e); }
    @EventHandler public void l(InventoryOpenEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void m(PlayerSwapHandItemsEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void n(PlayerItemConsumeEvent e) { block(e.getPlayer(), e); }
    @EventHandler public void o(EntityDamageEvent e) { block(e.getEntity(), e); }
    @EventHandler public void q(EntityDamageByEntityEvent e) { block(e.getDamager(), e); }
    @EventHandler public void r(EntityTargetEvent e) { if (e.getTarget() != null) block(e.getTarget(), e); }
    @EventHandler public void s(FoodLevelChangeEvent e) { block(e.getEntity(), e); }

    // ---------- storage ----------

    private String key(String name) { return name.toLowerCase(Locale.ROOT); }

    private String ip(Player p) {
        return p.getAddress() == null ? p.getName() : p.getAddress().getAddress().getHostAddress();
    }

    private String newSalt() {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }

    private String hash(String password, String salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), Base64.getDecoder().decode(salt), 120_000, 256);
            byte[] out = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return Base64.getEncoder().encodeToString(out);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private void load() {
        YamlConfiguration yml = YamlConfiguration.loadConfiguration(file);
        for (String k : yml.getKeys(false)) {
            accounts.put(k, new Account(yml.getString(k + ".name"), yml.getString(k + ".salt"), yml.getString(k + ".hash")));
        }
    }

    private void save() {
        YamlConfiguration yml = new YamlConfiguration();
        accounts.forEach((k, a) -> {
            yml.set(k + ".name", a.name());
            yml.set(k + ".salt", a.salt());
            yml.set(k + ".hash", a.hash());
        });
        try {
            yml.save(file);
        } catch (IOException e) {
            getLogger().severe("Could not save users.yml: " + e);
        }
    }
}
